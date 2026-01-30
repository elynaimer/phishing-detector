from flask import Flask, request, jsonify
from detector import PhishingDetector

app = Flask(__name__)
detector = PhishingDetector()

@app.route('/scan', methods=['POST'])
def scan_email():
    data = request.json
    
    body = data.get('body', '')
    sender = data.get('sender', '')
    links = data.get('links', [])

    result = detector.analyze(body, sender, links)
    return jsonify(result)

if __name__ == '__main__':
    app.run(port=5000, debug=True)