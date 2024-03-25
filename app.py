from flask import Flask, render_template, request, jsonify
import numpy as np
from tensorflow.keras.models import load_model

app = Flask(__name__)

# Load the saved model
model = load_model('model_saved01.h5')

# Define attack categories
attack_categories = ['Analysis', 'Backdoor', 'DoS', 'Exploits', 'Fuzzers', 'Generic', 'Normal', 'Reconnaissance', 'Shellcode', 'Worms']

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    # Get input data from the form
    proto = request.form['proto']
    state = request.form['state']
    sbytes = float(request.form['sbytes'])
    dbytes = float(request.form['dbytes'])
    sttl = float(request.form['sttl'])
    dttl = float(request.form['dttl'])
    sloss = float(request.form['sloss'])
    dloss = float(request.form['dloss'])
    service = request.form['service']
    ct_flw_http_mthd = float(request.form['ct_flw_http_mthd'])
    is_ftp_login = int(request.form['is_ftp_login'])
    ct_ftp_cmd = float(request.form['ct_ftp_cmd'])

    # Convert categorical variables to one-hot encoded format
    # Convert 'proto' to one-hot encoded format
    proto_index = ['tcp', 'udp', 'icmp'].index(proto.lower())
    proto_encoded = [0] * 3
    proto_encoded[proto_index] = 1

    # Convert 'state' to one-hot encoded format
    state_index = ['CON', 'INT', 'FIN', 'URH', 'REQ', 'ECO', 'RST', 'CLO', 'TXD', 'URN', 'no', 'ACC', 'PAR', 'MAS', 'TST', 'ECR'].index(state.upper())
    state_encoded = [0] * 16
    state_encoded[state_index] = 1

    # Convert 'service' to one-hot encoded format
    service_values = ['dns', 'http', 'smtp', 'ftp-data', 'ftp', 'ssh', 'pop3', 'snmp', 'ssl', 'irc', 'radius', 'dhcp']
    if service in service_values:
        service_index = service_values.index(service)
        service_encoded = [0] * len(service_values)
        service_encoded[service_index] = 1
    else:
        service_encoded = [1]  # Assuming (-) is encoded as all zeros

    # Combine all features into a single input array
    input_data = np.array([proto_encoded + state_encoded + [sbytes, dbytes, sttl, dttl, sloss, dloss] + service_encoded + [ct_flw_http_mthd, is_ftp_login, ct_ftp_cmd]])

    # Predict the attack category
    prediction = model.predict(input_data)
    print(prediction)
    predicted_attack_category = attack_categories[np.argmax(prediction)]
    print(predicted_attack_category)

    return jsonify({'predicted_attack_category': predicted_attack_category})

if __name__ == '__main__':
    app.run(debug=True)
