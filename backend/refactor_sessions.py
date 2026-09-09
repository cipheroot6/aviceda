import re

with open("db/sessions.py", "r") as f:
    content = f.read()

# Add singleton code
singleton_code = """
_db: aiosqlite.Connection | None = None

async def _get_db() -> aiosqlite.Connection:
    \"\"\"Return the shared database connection, creating it if needed.\"\"\"
    global _db
    if _db is None or not _db._running:
        _db = await aiosqlite.connect(DB_PATH)
        _db.row_factory = aiosqlite.Row
        await _db.execute("PRAGMA journal_mode=WAL")
    return _db

async def close_db() -> None:
    \"\"\"Close the shared database connection.\"\"\"
    global _db
    if _db is not None:
        await _db.close()
        _db = None
"""
content = content.replace("SCHEMA_PATH = Path(__file__).resolve().parent / \"schema.sql\"", "SCHEMA_PATH = Path(__file__).resolve().parent / \"schema.sql\"\n" + singleton_code)

def replace_with_block(match):
    prefix = match.group(1)
    body = match.group(2)
    # unindent body by 4 spaces
    lines = body.split("\n")
    unindented_lines = []
    for line in lines:
        if line.startswith("    "):
            unindented_lines.append(line[4:])
        else:
            unindented_lines.append(line)
    
    new_body = "\n".join(unindented_lines)
    # remove db.row_factory = aiosqlite.Row
    new_body = new_body.replace("db.row_factory = aiosqlite.Row\n", "")
    new_body = new_body.replace("    db.row_factory = aiosqlite.Row\n", "")

    return f"{prefix}db = await _get_db()\n{new_body}"

# Match all async with aiosqlite.connect except in init_db
# Let's find init_db first and keep it safe
init_db_idx = content.find("async def init_db")
if init_db_idx != -1:
    end_init_db = content.find("async def", init_db_idx + 1)
    if end_init_db == -1: end_init_db = len(content)
    init_db_content = content[init_db_idx:end_init_db]
    content = content[:init_db_idx] + "___INIT_DB_PLACEHOLDER___" + content[end_init_db:]

# Now replace others
pattern = r"([ \t]*)async with aiosqlite\.connect\(DB_PATH\) as db:\n((?:[ \t]+.*\n?)+)"
content = re.sub(pattern, replace_with_block, content)

# Restore init_db
if init_db_idx != -1:
    content = content.replace("___INIT_DB_PLACEHOLDER___", init_db_content)

with open("db/sessions.py", "w") as f:
    f.write(content)
