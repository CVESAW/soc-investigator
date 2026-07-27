@echo off
setlocal enabledelayedexpansion
set "ROOT=%~dp0"
title SOC Investigator - launcher

echo ==========================================================
echo    SOC Investigator - launching all services
echo ==========================================================
echo.

REM ---------------------------------------------------------------
REM 0. First-run setup (only runs if something is missing)
REM ---------------------------------------------------------------

if exist "%ROOT%backend\.env" goto have_env
echo [setup] Creating backend\.env from template.
echo         IMPORTANT: edit backend\.env and set ELASTIC_PASSWORD
echo         (use SOC_APP_PASSWORD from infrastructure\elastic\.env).
copy "%ROOT%backend\.env.example" "%ROOT%backend\.env" >nul
:have_env

if exist "%ROOT%backend\.venv\Scripts\python.exe" goto have_venv
echo [setup] Creating Python virtualenv and installing backend deps ^(one time^)...
pushd "%ROOT%backend"
python -m venv .venv
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\python -m pip install -r requirements.txt
popd
:have_venv

if exist "%ROOT%frontend\node_modules" goto have_node
echo [setup] Installing frontend deps ^(npm install, one time^)...
pushd "%ROOT%frontend"
call npm install
popd
:have_node

REM ---------------------------------------------------------------
REM 1. Elasticsearch (Docker)
REM ---------------------------------------------------------------
echo [1/4] Checking Elasticsearch on :9200 ...
curl -s -o nul --connect-timeout 3 http://localhost:9200
if not errorlevel 1 goto es_ok

echo       Not reachable - starting the Docker stack ^(elasticsearch + kibana^)...
pushd "%ROOT%infrastructure\elastic"
docker compose up -d
popd
echo       Waiting for Elasticsearch to answer...
set /a t=0
:es_wait
timeout /t 3 /nobreak >nul
curl -s -o nul --connect-timeout 3 http://localhost:9200
if not errorlevel 1 goto es_ok
set /a t+=1
if !t! lss 40 goto es_wait
echo       WARNING: Elasticsearch still not answering. Continuing anyway.
echo       First run? Load the dataset in a separate terminal with:
echo         cd infrastructure\elastic  ^&^&  docker compose run --rm loader setup
goto es_done
:es_ok
echo       Elasticsearch is up.
:es_done
echo.

REM ---------------------------------------------------------------
REM 2. Backend (FastAPI :8000) in its own window
REM ---------------------------------------------------------------
echo [2/4] Starting backend (FastAPI :8000)...
start "SOC backend :8000" /d "%ROOT%backend" cmd /k .venv\Scripts\python -m uvicorn app.main:app --reload --port 8000

REM ---------------------------------------------------------------
REM 3. Frontend (Vite :5173) in its own window
REM ---------------------------------------------------------------
echo [3/4] Starting frontend (Vite :5173)...
start "SOC frontend :5173" /d "%ROOT%frontend" cmd /k npm run dev

REM ---------------------------------------------------------------
REM 4. Wait for the backend, then open the browser
REM ---------------------------------------------------------------
echo [4/4] Waiting for the backend to be ready...
set /a t=0
:be_wait
timeout /t 2 /nobreak >nul
curl -s -o nul --connect-timeout 2 http://localhost:8000/api/system/health
if not errorlevel 1 goto be_ok
set /a t+=1
if !t! lss 30 goto be_wait
echo       Backend slow to start - opening the browser anyway.
:be_ok

echo       Opening the app and the Elastic portal (Kibana)...
start "" http://localhost:5173
start "" http://localhost:5601

echo.
echo ==========================================================
echo    Running.
echo      Frontend : http://localhost:5173
echo      Backend  : http://localhost:8000/docs
echo      Kibana   : http://localhost:5601
echo                 login: elastic / (ELASTIC_PASSWORD in
echo                 infrastructure\elastic\.env)
echo.
echo    Note: on a COLD start Kibana needs ~60-90s before it
echo    loads - if you see "Kibana server is not ready yet",
echo    just refresh the tab.
echo.
echo    Two service windows opened (backend + frontend).
echo    Close them, or run stop.bat, to shut everything down.
echo ==========================================================
echo.
pause
