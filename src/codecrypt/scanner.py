"""orchestrates the llm vuln scan across every file in a walk result."""

from .chunker import chunk_file
from .llm import analyze_chunk


def scan_files(walk_result, progress_callback=None) -> dict:
    """chunks + scans every file, returns merged vulnerabilities and any chunk failures.

    progress_callback(current, total, file_path, file_chunk_index, file_chunk_total)
    gets called before each chunk, if given - lets the ui show a progress bar
    without this module knowing about streamlit.
    """
    all_chunks = []
    file_chunk_counts = {}  # file_path -> total chunks for that file
    for scanned_file in walk_result.files:
        file_chunks = chunk_file(scanned_file)
        all_chunks.extend(file_chunks)
        file_chunk_counts[scanned_file.path] = len(file_chunks)

    vulnerabilities = []
    failed_chunks = []  # (file_path, start_line, end_line, error message)
    file_chunk_seen = {}  # running per-file chunk counter

    for i, chunk in enumerate(all_chunks, start=1):
        file_chunk_seen[chunk.file_path] = file_chunk_seen.get(chunk.file_path, 0) + 1

        if progress_callback:
            progress_callback(
                i, len(all_chunks), chunk.file_path,
                file_chunk_seen[chunk.file_path], file_chunk_counts[chunk.file_path],
            )

        try:
            vulnerabilities.extend(analyze_chunk(chunk))
        except Exception as e:
            # one bad chunk (rate limit that never recovers, garbage response
            # twice in a row, whatever) shouldn't kill the rest of the scan
            failed_chunks.append((chunk.file_path, chunk.start_line, chunk.end_line, str(e)))

    return {
        "vulnerabilities": vulnerabilities,
        "failed_chunks": failed_chunks,
        "chunks_scanned": len(all_chunks) - len(failed_chunks),
        "chunks_total": len(all_chunks),
    }
