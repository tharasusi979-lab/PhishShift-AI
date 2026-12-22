
import pandas as pd

# Load the phishing dataset
data = pd.read_csv("dataset/phishing_dataset.csv")

# Display first 5 records
print(data.head())

# Display dataset information
print("\nDataset Information:")
print(data.info())

# Count phishing and legitimate URLs
print("\nURL Category Count:")
print(data["label"].value_counts())
