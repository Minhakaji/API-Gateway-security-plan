@echo off
REM ==========================================================================
REM  APIGuard-ML: tu dong cai dat va chay toan bo du an tren Windows.
REM  Cac buoc: tao moi truong .venv -> cai thu vien -> tai du lieu CSIC 2010
REM  -> huan luyen, danh gia 2 mo-dun -> demo dich vu -> chay test.
REM  Toan bo ket qua duoc ghi vao run_log.txt (de kiem tra lai).
REM ==========================================================================
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONUTF8=1
set LOG=run_log.txt
echo [%date% %time%] Bat dau > %LOG%

REM ---- Tim Python: uu tien trinh khoi chay "py", sau do "python" ----
set PY=
where py >nul 2>nul && set PY=py -3
if not defined PY (where python >nul 2>nul && set PY=python)
if not defined PY (
  echo [LOI] Chua cai Python. Tai tai https://www.python.org/downloads/ va tick "Add python.exe to PATH". >> %LOG%
  type %LOG%
  pause
  exit /b 1
)
%PY% --version >> %LOG% 2>&1 || (
  echo [LOI] Lenh Python khong chay duoc. Hay cai Python tu python.org. >> %LOG%
  type %LOG%
  pause
  exit /b 1
)

REM ---- Kiem tra Git (can de tai du lieu) ----
where git >nul 2>nul || echo [CANH BAO] Chua cai Git: buoc tai du lieu CSIC se loi. Tai tai https://git-scm.com/downloads/win >> %LOG%

REM ---- 1. Tao moi truong ao ----
if not exist .venv\Scripts\python.exe (
  echo [1/3] Tao moi truong .venv ...
  %PY% -m venv .venv >> %LOG% 2>&1
)
set VPY=.venv\Scripts\python.exe

REM ---- 2. Cai thu vien ----
echo [2/3] Cai thu vien (lan dau mat vai phut) ...
%VPY% -m pip install --upgrade pip >> %LOG% 2>&1
%VPY% -m pip install -r requirements.txt >> %LOG% 2>&1 || (
  echo [LOI] Cai thu vien that bai, xem run_log.txt >> %LOG%
  type %LOG%
  pause
  exit /b 1
)

REM ---- 3. Chay toan bo du an ----
echo [3/3] Huan luyen, danh gia, demo va test ...
%VPY% scripts\run_all.py >> %LOG% 2>&1
if errorlevel 1 (echo [KET QUA] CO LOI, xem chi tiet o tren. >> %LOG%) else (echo [KET QUA] THANH CONG. Ket qua nam trong thu muc reports\ >> %LOG%)
echo [%date% %time%] Ket thuc >> %LOG%

type %LOG%
echo.
pause
