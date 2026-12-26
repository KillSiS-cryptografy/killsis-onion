@echo off
python -m pip install pyinstaller
python -m PyInstaller killsis-onion.spec
copy seeds.txt dist\
copy config.example.json dist\config.json
echo done: dist\killsis-onion.exe
