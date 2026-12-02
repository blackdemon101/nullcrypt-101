@echo off
echo [NULLCRYPT 101] Building standalone executable...
pyinstaller ^
  --noconfirm ^
  --onefile ^
  --noconsole ^
  --icon=assets/icon.ico ^
  --name=NullCrypt101 ^
  --add-data="assets;assets" ^
  --add-data="data;data" ^
  --collect-data=customtkinter ^
  --collect-submodules=Crypto ^
  --collect-submodules=cryptography ^
  --hidden-import=customtkinter ^
  --hidden-import=cryptography ^
  --hidden-import=argon2 ^
  --hidden-import=bcrypt ^
  --hidden-import=blake3 ^
  --hidden-import=xxhash ^
  --hidden-import=brotli ^
  --hidden-import=qrcode ^
  --hidden-import=PIL ^
  --hidden-import=defusedxml ^
  --hidden-import=mutagen ^
  --clean ^
  main.py
echo [NULLCRYPT 101] Done. Output: dist\NullCrypt101.exe
