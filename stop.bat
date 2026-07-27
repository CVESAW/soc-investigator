@echo off
setlocal
set "ROOT=%~dp0"
title SOC Investigator - stop

echo Stopping SOC Investigator services...

REM Close the backend and frontend windows opened by start.bat (by title).
taskkill /FI "WINDOWTITLE eq SOC backend :8000*" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq SOC frontend :5173*" /T /F >nul 2>&1

echo   Backend and frontend windows closed (if they were open).
echo.

REM Elasticsearch is left running by default (startup is slow).
REM Pass  stop.bat elastic  to also stop the Docker stack.
if /I "%~1"=="elastic" (
  echo Stopping the Elasticsearch/Kibana Docker stack ^(data is kept^)...
  pushd "%ROOT%infrastructure\elastic"
  docker compose stop
  popd
) else (
  echo Elasticsearch/Kibana left running.  Run  stop.bat elastic  to stop them too.
)

echo.
echo Done.
timeout /t 3 /nobreak >nul
