# Vulnerability Scanner Mini Project

This task_2 project is a safe learning tool that checks a target host for basic exposure and common weak signals.

## What it does

- Scans a configurable list of ports for open services
- Reads banners when available and flags obvious outdated versions
- Checks HTTP/HTTPS responses for missing security headers
- Generates a short text or JSON report

## What it does not do

- It does not exploit services
- It does not brute force credentials
- It does not attempt intrusive vulnerability testing

## Run it

From the `task_2` folder:

```bash
c:/Users/chakr/OneDrive/Desktop/thiranex/.venv/Scripts/python.exe main.py 127.0.0.1 --ports 22,80,443
```

Example with a URL:

```bash
c:/Users/chakr/OneDrive/Desktop/thiranex/.venv/Scripts/python.exe main.py http://example.com --ports 80,443
```

JSON output:

```bash
c:/Users/chakr/OneDrive/Desktop/thiranex/.venv/Scripts/python.exe main.py 127.0.0.1 --ports 22,80,443 --json
```

## Learning notes

- Open ports expand the attack surface.
- Security headers help defend against common browser-side attacks.
- Version banners can reveal software that may need patching.
