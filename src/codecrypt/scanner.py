"""orchestrates the llm vuln scan across every file in a walk result.

two entry points:
- scan_files(): plain synchronous version, still handy for scripts/tests
- scan_files_streaming(): same work but pushes events onto a queue so a
  background thread can run it while the main thread keeps the ui ticking
  every second (needed for the real-time timer / live terminal feed)
"""

import time

from .chunker import chunk_file
from .llm import analyze_chunk


def _chunk_generator(walk_result):
    """yields (chunk, file_chunk_idx, file_chunk_total, chunk_num, total_chunks)
    for every chunk across every file, in order."""
    all_chunks = []
    file_chunk_counts = {}  # file_path -> total chunks for that file
    for scanned_file in walk_result.files:
        file_chunks = chunk_file(scanned_file)
        all_chunks.extend(file_chunks)
        file_chunk_counts[scanned_file.path] = len(file_chunks)

    file_chunk_seen = {}
    for i, chunk in enumerate(all_chunks, start=1):
        file_chunk_seen[chunk.file_path] = file_chunk_seen.get(chunk.file_path, 0) + 1
        yield chunk, file_chunk_seen[chunk.file_path], file_chunk_counts[chunk.file_path], i, len(all_chunks)


def count_chunks(walk_result) -> int:
    """total chunk count with no llm calls involved - used for the upfront time estimate."""
    return sum(len(chunk_file(f)) for f in walk_result.files)


def scan_files(walk_result, progress_callback=None) -> dict:
    """chunks + scans every file, returns merged vulnerabilities and any chunk failures.

    progress_callback(current, total, file_path, file_chunk_index, file_chunk_total)
    gets called before each chunk, if given.
    """
    vulnerabilities = []
    failed_chunks = []  # (file_path, start_line, end_line, error message)
    total_chunks = 0

    for chunk, file_chunk_idx, file_chunk_total, i, total in _chunk_generator(walk_result):
        total_chunks = total
        if progress_callback:
            progress_callback(i, total, chunk.file_path, file_chunk_idx, file_chunk_total)

        try:
            vulnerabilities.extend(analyze_chunk(chunk))
        except Exception as e:
            # one bad chunk (rate limit that never recovers, garbage response
            # twice in a row, whatever) shouldn't kill the rest of the scan
            failed_chunks.append((chunk.file_path, chunk.start_line, chunk.end_line, str(e)))

    return {
        "vulnerabilities": vulnerabilities,
        "failed_chunks": failed_chunks,
        "chunks_scanned": total_chunks - len(failed_chunks),
        "chunks_total": total_chunks,
    }


def scan_files_streaming(walk_result, event_queue) -> None:
    """same scan as scan_files(), but reports progress via events on a queue
    instead of a synchronous callback - meant to run in a background thread
    so the main (streamlit) thread is free to keep updating the ui every
    second instead of only whenever a chunk actually finishes.

    events pushed onto event_queue (dicts):
      {"type": "chunk_start",  "file", "chunk_idx", "chunk_total", "chunk_num", "total_chunks"}
      {"type": "chunk_done",   "file", "vulnerabilities": [...], "duration", "chunk_num", "total_chunks"}
      {"type": "chunk_failed", "file", "error", "duration", "chunk_num", "total_chunks"}
      {"type": "done", "result": {...same shape scan_files() returns...}}
    """
    vulnerabilities = []
    failed_chunks = []
    total_chunks = 0

    for chunk, file_chunk_idx, file_chunk_total, i, total in _chunk_generator(walk_result):
        total_chunks = total
        event_queue.put({
            "type": "chunk_start",
            "file": chunk.file_path,
            "chunk_idx": file_chunk_idx,
            "chunk_total": file_chunk_total,
            "chunk_num": i,
            "total_chunks": total,
        })

        start = time.time()
        try:
            chunk_vulns = analyze_chunk(chunk)
            vulnerabilities.extend(chunk_vulns)
            event_queue.put({
                "type": "chunk_done",
                "file": chunk.file_path,
                "vulnerabilities": chunk_vulns,
                "duration": time.time() - start,
                "chunk_num": i,
                "total_chunks": total,
            })
        except Exception as e:
            failed_chunks.append((chunk.file_path, chunk.start_line, chunk.end_line, str(e)))
            event_queue.put({
                "type": "chunk_failed",
                "file": chunk.file_path,
                "error": str(e),
                "duration": time.time() - start,
                "chunk_num": i,
                "total_chunks": total,
            })

    event_queue.put({
        "type": "done",
        "result": {
            "vulnerabilities": vulnerabilities,
            "failed_chunks": failed_chunks,
            "chunks_scanned": total_chunks - len(failed_chunks),
            "chunks_total": total_chunks,
        },
    })
