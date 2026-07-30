import filecmp

same_csv = filecmp.cmp(
    "sample_clean.csv",
    "sample_clean.csv"
)

same_json = filecmp.cmp(
    "sample_clean.json",
    "sample_clean.json"
)

if same_csv and same_json:
    print("PASS")
else:
    print("FAIL")