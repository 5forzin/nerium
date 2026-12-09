"""Print selected module sections of a Duck export (first line only for the summary list if no names are given)."""
import re
import sys

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
starts = [(m.start(), m.group(1), m.group(2)) for m in re.finditer(r"(?m)^  \[([^\]]+)\] (\S.*?)\s*$", text)]
wanted = sys.argv[2:]
for index, (start, severity, name) in enumerate(starts):
    end = starts[index + 1][0] if index + 1 < len(starts) else len(text)
    if name in wanted:
        print(text[start:end].strip()[: int(9000)])
        print("~" * 100)
