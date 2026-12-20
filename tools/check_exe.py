import sys
from PyInstaller.archive.readers import CArchiveReader
r = CArchiveReader(sys.argv[1])
hit = [n for n in r.toc if n.replace("\\", "/").endswith("assets/themes/blue.json")]
print("blue.json im Programm:", hit)
sys.exit(0 if hit else 1)
