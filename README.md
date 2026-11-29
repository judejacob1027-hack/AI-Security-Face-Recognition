# AI Security - Face Recognition & Access Control System

AI-powered face recognition security and attendance system built with Python.

## Features
- Admin login and authentication
- Create new user account
- Face registration and recognition
- Attendance management
- Unknown-face detection and snapshots
- Security incident and event logging
- AES-256-GCM encrypted storage and encrypted face data
- Liveness / anti-spoofing checks
- User profile management and duplicate attendance prevention
- Security-focused desktop interface

## Security
Sensitive runtime data is excluded from GitHub via `.gitignore` so each new installation starts with its own fresh local vault.

Protected local data:
- `secure_data/`
- `*.key` (`vault.key`)
- `users.txt`
- `face_model.yml`
- `venv/`
- `__pycache__/`

## Requirements
- OS: Windows 10/11 (PowerShell)
- Python: Python 3.11 (64-bit) recommended for pre-built `dlib` wheels
- Webcam: Required for live face capture and login (optional for `pytest`)
- Git: Required to clone the repository

## Step-by-Step Setup & Usage Commands

### Step 1: Clone the Repository and Enter the Folder (`cd`)
Open PowerShell and run:

```powershell
git clone [https://github.com/judejacob1027-hack/AI-Security-Face-Recognition.git](https://github.com/judejacob1027-hack/AI-Security-Face-Recognition.git)
cd AI-Security-Face-Recognition
Step 2: Create a Virtual Environment (venv)
PowerShell

python -m venv venv

Step 3: Activate venv (Optional) and Install Dependencies

Option A - Activate venv first:
PowerShell

.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt

Option B - Run directly using the venv executable without activating:
PowerShell

.\venv\Scripts\python.exe -m pip install --upgrade pip
.\venv\Scripts\pip.exe install -r requirements.txt

Step 4: Run the Application (app.py)

If venv is already activated:
PowerShell

python app.py

Or directly using the venv Python executable:
PowerShell

.\venv\Scripts\python.exe app.py
