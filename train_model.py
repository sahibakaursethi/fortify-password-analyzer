
import os
import joblib
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, ConfusionMatrixDisplay
from analyzer import extract_features, FEATURE_COLUMNS

DATASET_PATH = "data/pwlds_full.csv"
MODEL_PATH = "models/password_model.joblib"
SAMPLES_PER_CLASS = 50000
CHUNK_SIZE = 100000

def load_sample():
    print("Reading dataset in chunks...")
    samples = []

    for chunk in pd.read_csv(DATASET_PATH, usecols=["Password", "Strength_Level"], chunksize=CHUNK_SIZE, keep_default_na=False):
        chunk["Strength_Level"] = pd.to_numeric(chunk["Strength_Level"], errors="coerce")
        chunk = chunk.dropna(subset=["Strength_Level"])
        chunk = chunk[chunk["Password"].str.len() > 0]

        for label, group in chunk.groupby("Strength_Level"):
            samples.append(group.sample(n=min(len(group), 5000), random_state=42))

    df = pd.concat(samples, ignore_index=True)

    sampled_groups = []
    for label, group in df.groupby("Strength_Level"):
        sampled_groups.append(group.sample(n=min(len(group), SAMPLES_PER_CLASS), random_state=42))

    return pd.concat(sampled_groups, ignore_index=True)

def train_model():
    if not os.path.exists(DATASET_PATH):
        print("Dataset not found! Run download_dataset.py first.")
        return

    df = load_sample()

    print("\nSample size:", len(df))
    print("\nClass distribution:")
    print(df["Strength_Level"].value_counts().sort_index())

    print("\nExtracting password features...")
    features = []

    for start in range(0, len(df), 10000):
        batch = df["Password"].iloc[start:start + 10000]
        features.extend(batch.apply(extract_features).tolist())
        print(f"Processed {min(start + 10000, len(df))}/{len(df)} passwords")

    X = pd.DataFrame(features, columns=FEATURE_COLUMNS)
    y = df["Strength_Level"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("\nTraining Random Forest model...")
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=15,
        min_samples_split=5,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced"
    )
    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    print("\nModel Evaluation")
    print("-------------------------")
    print("Accuracy:", round(accuracy_score(y_test, predictions), 4))
    print("\nClassification Report:")
    print(classification_report(y_test, predictions, zero_division=0))

    os.makedirs("models", exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print("\nModel saved to:", MODEL_PATH)

    os.makedirs("reports", exist_ok=True)
    display = ConfusionMatrixDisplay(
        confusion_matrix=confusion_matrix(y_test, predictions),
        display_labels=model.classes_
    )
    display.plot()
    plt.title("Password Strength Classification")
    plt.tight_layout()
    plt.savefig("reports/confusion_matrix.png")
    plt.close()

    print("Confusion matrix saved to reports/confusion_matrix.png")

if __name__ == "__main__":
    train_model()
