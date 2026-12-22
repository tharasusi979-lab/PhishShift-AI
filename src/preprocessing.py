
import pandas as pd

# Load dataset
data = pd.read_csv("dataset/phishing_dataset.csv")

# Remove duplicate rows
data = data.drop_duplicates()

# Remove missing values
data = data.dropna()

# Remove extra spaces
data["url"] = data["url"].str.strip()
data["label"] = data["label"].str.strip().str.lower()

# Display cleaned dataset
print("Cleaned Dataset:")
print(data)

# Display final dataset shape
print("\nFinal Dataset Shape:", data.shape)

print("\nPreprocessing Completed Successfully!")
