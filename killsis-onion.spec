a = Analysis(["onion.py"], pathex=[], binaries=[], datas=[("seeds.txt", "."), ("config.example.json", ".")], hiddenimports=[], hookspath=[], runtime_hooks=[], excludes=[], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="killsis-onion", debug=False, strip=False, upx=True, console=True)
