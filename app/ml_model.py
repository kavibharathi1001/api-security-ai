from sklearn.ensemble import IsolationForest
import numpy as np

# Train with normal behavior
# (requests per minute — normal traffic)
training_data = np.array([[1], [2], [3], [5], [7], [10]])

model = IsolationForest(contamination=0.2)
model.fit(training_data)

def is_anomaly(value):
    prediction = model.predict([[value]])
    return prediction[0] == -1