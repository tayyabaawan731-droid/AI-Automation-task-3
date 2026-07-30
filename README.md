# AI-Automation-task-3
Python-based security log normalizer developed for THE ARZENS Engineering Internship. This project parses firewall, authentication, DNS, and JSON logs, normalizes timestamps, validates data, and exports clean CSV and JSON outputs.
# Security Log Normalizer

## Overview

This project was developed as part of Assignment 3 of THE ARZENS Engineering Internship Program (AI, Automation & Security Engineering Track). The tool processes messy security logs, normalizes timestamps, validates data, and exports clean CSV and JSON files.

## Features

* Parse firewall logs
* Parse authentication logs
* Parse DNS logs
* Parse JSON logs
* Normalize timestamps to ISO 8601 format
* Export data to CSV and JSON
* Validate log fields
* Generate reproducible outputs

## Project Files

* `normalizer.py`
* `sample_mixed_logs.txt`
* `sample_clean.csv`
* `sample_clean.json`
* `data_dictionary.txt`
* `checksum.py`
* `test_reproducibility.py`
* `requirements.txt`
* `ENVIRONMENT.md`

## Requirements

* Python 3.9 or above

## Usage

```bash
python normalizer.py --input sample_mixed_logs.txt --output-csv sample_clean.csv --output-json sample_clean.json
```

## Output

The program generates the following files:

* `sample_clean.csv`
* `sample_clean.json`

## Author

Tayyaba Awan

## AI Assistance Note

ChatGPT was used for brainstorming, debugging, documentation support, and understanding assignment requirements. All final code, testing, and verification were completed by the author.

