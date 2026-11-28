
import os
import joblib
import pandas as pd
from analyzer import extract_features, FEATURE_COLUMNS

MODEL_PATH = os.path.join("models", "password_model.joblib")

_model = None

def load_model():
    global _model

    if _model is None:
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError("Trained model not found. Run train_model.py first.")

        _model = joblib.load(MODEL_PATH)

    return _model

def predict_strength(password):
    if not isinstance(password, str) or not password:
        raise ValueError("Please provide a valid password.")

    model = load_model()

    features = extract_features(password)
    input_data = pd.DataFrame([features], columns=FEATURE_COLUMNS)

    prediction = model.predict(input_data)[0]

    return int(prediction)

def predict_strength_details(password):
    if not isinstance(password, str) or not password:
        raise ValueError("Please provide a valid password.")

    model = load_model()

    features = extract_features(password)
    input_data = pd.DataFrame([features], columns=FEATURE_COLUMNS)

    prediction = int(model.predict(input_data)[0])
    probabilities = model.predict_proba(input_data)[0]

    return {
        "predicted_class": prediction,
        "probabilities": {
            int(label): round(float(probability), 4)
            for label, probability in zip(model.classes_, probabilities)
        }
    }

if __name__ == "__main__":
    test_password = input("Enter a test password: ")

    try:
        result = predict_strength_details(test_password)

        print("\nML Prediction")
        print("-------------------------")
        print("Predicted strength class:", result["predicted_class"])
        print("Class probabilities:")

        for label, probability in result["probabilities"].items():
            print(f"Class {label}: {probability * 100:.2f}%")

    except (ValueError, FileNotFoundError) as error:
        print("Error:", error)
