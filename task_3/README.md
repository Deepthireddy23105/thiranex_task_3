# Phishing Email Detection Model

This task_3 project trains a small Scikit-learn model to classify emails as phishing or safe.

## What it does

- Trains on a labeled dataset of phishing and legitimate emails
- Extracts textual and URL-style signals from the email body
- Classifies emails as `Phishing` or `Safe`
- Prints accuracy and a confusion matrix

## Features used

- TF-IDF text features
- URL count
- Phishing keyword hits
- Suspicious IP-based URLs
- Exclamation and dollar-sign counts
- Uppercase ratio
- Attachment mentions

## Run it

From the `task_3` folder:

```bash
c:/Users/chakr/OneDrive/Desktop/thiranex/.venv/Scripts/python.exe main.py
```

To classify a custom email after training:

```bash
c:/Users/chakr/OneDrive/Desktop/thiranex/.venv/Scripts/python.exe main.py --predict "Urgent: verify your account at http://example.com now"
```

## Learning note

This is a compact educational model for phishing detection. Real-world systems usually need much larger datasets and more careful evaluation.
