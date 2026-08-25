"""splits a scanned file into line chunks small enough to send to the llm.

the trick here: we don't do any line-number math when merging results back.
each chunk's prompt text already has the real, original line numbers baked
into it (e.g. "142: some_code"), so the model just echoes the number it saw -
no offset tracking needed and no chance of boundary bugs.
"""

from dataclasses import dataclass

# ~180 lines keeps chunks well within context for most models while still
# giving enough surrounding code for the llm to reason about context
CHUNK_SIZE = 180


@dataclass
class Chunk:
    file_path: str
    language: str
    start_line: int
    end_line: int
    lines: list  # list of (line_number, content) - original numbers, not relative


def chunk_file(scanned_file, chunk_size: int = CHUNK_SIZE) -> list:
    """splits scanned_file.lines into Chunk objects. small files -> single chunk."""
    lines = scanned_file.lines
    if not lines:
        return []

    chunks = []
    for i in range(0, len(lines), chunk_size):
        piece = lines[i : i + chunk_size]
        chunks.append(
            Chunk(
                file_path=scanned_file.path,
                language=scanned_file.language,
                start_line=piece[0][0],
                end_line=piece[-1][0],
                lines=piece,
            )
        )
    return chunks


def render_chunk_code(chunk: Chunk) -> str:
    """turns a chunk's lines into 'LINE_NO: content' text for the prompt."""
    return "\n".join(f"{line_no}: {content}" for line_no, content in chunk.lines)
