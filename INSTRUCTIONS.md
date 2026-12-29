# Instructions

## Requirements
- Python 3.9 or newer
- `pip install requests` (only for `export_okta.py`)
- Approved read-only or auditor access to each system you export

## Try it with sample data
    python access_review.py --exports sample_exports --employees sample_employees.csv

On a Mac, use `python3`.

## Run a real review
1. Make a folder called `exports`.
2. Save each export there. **The start of the file name matters** (see [EXPORT_GUIDE.md](EXPORT_GUIDE.md)).
3. Save your HR list as `employees.csv`, in the same format as `sample_employees.csv`.
   - `status` is `active`, `leave` or `terminated`. Include people who left, or they show as "not in employee list."
   - `aliases` holds usernames that aren't the person's email, separated by semicolons.
4. Run `python access_review.py`.
5. Fix anything under PROBLEMS TO FIX or NOT REVIEWED in the summary, then run it again.
6. Have reviewers fill in `decision`, `decided_by`, `decision_date` and `comments`.
7. After access is removed, export again and re-run to prove it is gone.

## Protect the files
Exports and results show who has access to what. Keep them in an approved work location, never in a personal account or a code repository. The included `.gitignore` helps prevent accidental uploads.
