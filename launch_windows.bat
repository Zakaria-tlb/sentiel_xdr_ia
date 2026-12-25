@echo off
setlocal
title Sentinel-XDR IA - Interface simplifiee v4
pushd "%~dp0"
if errorlevel 1 goto directory_error
echo.
echo Sentinel-XDR IA - Interface simplifiee v4
echo Dossier actif : %CD%
echo.
if not exist "start_local.py" goto missing_files
if not exist "app.py" goto missing_files
if not exist "static\index.html" goto missing_files
if not exist "artifacts\official\bundle.joblib" goto missing_files
if not exist "requirements.txt" goto missing_files
set "PYTHONPATH="
set "SENTINEL_ARTIFACTS="
set "PYTHON_EXE=.venv\Scripts\python.exe"
if exist "%PYTHON_EXE%" goto check_venv
py -3.13 --version >nul 2>&1
if not errorlevel 1 goto python313
py -3.12 --version >nul 2>&1
if not errorlevel 1 goto python312
goto no_python

:python313
py -3.13 -m venv .venv
if errorlevel 1 goto error
goto check_venv

:python312
py -3.12 -m venv .venv
if errorlevel 1 goto error

:check_venv
"%PYTHON_EXE%" --version
if errorlevel 1 goto bad_venv
echo Verification des dependances...
"%PYTHON_EXE%" -m pip install -r "%CD%\requirements.txt"
if errorlevel 1 goto error
echo.
echo Demarrage de la nouvelle interface locale...
echo Le navigateur sera ouvert uniquement apres verification de la version.
echo Ctrl+C pour arreter le serveur.
"%PYTHON_EXE%" "%CD%\start_local.py"
if errorlevel 1 goto error
popd
exit /b 0

:bad_venv
echo L'environnement .venv ne fonctionne plus.
echo Renomme le dossier .venv en .venv_old puis relance ce fichier.
goto error

:no_python
echo Python 3.13 ou 3.12 est requis. Lance py -0p pour voir les versions.
goto error

:missing_files
echo Fichiers manquants. Extrais tout le ZIP avant de lancer ce fichier.
goto error

:directory_error
echo Impossible d'ouvrir le dossier du projet.
pause
exit /b 1

:error
echo.
echo Echec. Lis le message d'erreur affiche ci-dessus.
pause
popd
exit /b 1
