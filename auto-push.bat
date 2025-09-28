@echo off
REM Auto commit and push changes to GitHub

REM Set your commit message
set /p MESSAGE="Enter commit message: "

git add .
git commit -m "%MESSAGE%"
git push origin master

pause