
import pandas as pd
import numpy as np

from pathlib import Path
from sklearn.model_selection import StratifiedGroupKFold

# Locate the project and dataset folders
project_root = Path(__file__).resolve().parent.parent
data_folder = project_root / "dataset" / "raw"

files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv"
]

constant_features = [
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "CWE Flag Count",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate"
]

# 1. Load and combine both datasets
dataframes = []

for filename in files:
    print("Loading:", filename)

    df = pd.read_csv(data_folder / filename)
    df.columns = df.columns.str.strip()

    dataframes.append(df)

combined = pd.concat(dataframes, ignore_index=True)

print("\nCombined dataset shape:", combined.shape)

# 2. Remove constant features
combined = combined.drop(columns=constant_features)

# 3. Separate features and target
X = combined.drop(columns=["Label"])
y = combined["Label"]

# 4. Convert infinity into missing values
X = X.replace([np.inf, -np.inf], np.nan)

print("\nClass distribution:")
print(y.value_counts())

# 5. Create groups using identical feature patterns
groups = pd.util.hash_pandas_object(
    X, index=False
)

# 6. Check whether identical features have conflicting labels
group_labels = pd.DataFrame({
    "group": groups,
    "label": y
})

conflicts = (
    group_labels.groupby("group")["label"].nunique() > 1
).sum()

print("\nGroups with conflicting labels:", conflicts)

if conflicts > 0:
    raise ValueError(
        "Identical feature patterns have different labels. "
        "Investigate before splitting."
    )

# 7. Perform stratified, group-aware splitting
splitter = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

train_indices, test_indices = next(
    splitter.split(X, y, groups)
)

X_train = X.iloc[train_indices]
X_test = X.iloc[test_indices]

y_train = y.iloc[train_indices]
y_test = y.iloc[test_indices]

# 8. Display results
print("\nTRAINING DATA")
print("Rows:", len(X_train))
print(y_train.value_counts(normalize=True) * 100)

print("\nTESTING DATA")
print("Rows:", len(X_test))
print(y_test.value_counts(normalize=True) * 100)

print("\nTraining and testing split completed!")

