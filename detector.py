import re
import os
from dotenv import load_dotenv
import google.generativeai as genai

# Load environment variables
load_dotenv()
API_KEY = os.getenv("GEMINI_API_KEY")

if API_KEY:
    genai.configure(api_key=API_KEY)
    model = genai.GenerativeModel('gemini-2.0-flash')

class PhishingDetector:
    def __init__(self):
        # Heuristic Keywords
        self.urgency_keywords = ["urgent", "immediate action", "account suspended", "24 hours"]
        self.action_keywords = ["verify your account", "update payment", "confirm password", "login attempt"]
        self.suspicious_domains = ["bit.ly", "tinyurl.com", "free-gift", "ngrok"]

    # --- THIS FUNCTION MUST BE INDENTED INSIDE THE CLASS ---
    def get_ai_score(self, email_body):
        """
        Sends the email to AI and asks for a risk score (0-100).
        """
        if not API_KEY:
            return 0
            
        try:
            prompt = f"""
            Act as a cybersecurity expert. Analyze the following email content for phishing indicators.
            
            EMAIL CONTENT:
            "{email_body}"
            
            TASK:
            1. Analyze the tone, context, and intent.
            2. Assign a risk score from 0 (Safe) to 100 (Definite Phishing).
            3. Return ONLY the number. No explanation.
            """
            
            response = model.generate_content(prompt)
            match = re.search(r'\d+', response.text)
            return int(match.group()) if match else 0
        except Exception as e:
            print(f"AI Error: {e}")
            return 0 

    def analyze(self, email_body, sender, links):
        # 1. Rules Logic
        heuristic_score = 0
        reasons = []
        body_lower = email_body.lower()

        # Check Urgency
        for word in self.urgency_keywords:
            if word in body_lower:
                heuristic_score += 20
                reasons.append(f"Rule: Urgent language detected ('{word}')")
                break 

        # Check Sensitive Actions
        for word in self.action_keywords:
            if word in body_lower:
                heuristic_score += 25
                reasons.append(f"Rule: Request for sensitive action ('{word}')")
                break 

        # Check Links
        for link in links:
            for domain in self.suspicious_domains:
                if domain in link:
                    heuristic_score += 30
                    reasons.append(f"Rule: Suspicious link detected ({domain})")
                    break

        # Check Impersonation
        if ("support" in sender or "security" in sender) and "@gmail.com" in sender:
            heuristic_score += 40
            reasons.append("Rule: Official sender using public domain")

        # 2. AI Logic
        ai_score = self.get_ai_score(email_body)
        
        if ai_score > 0:
            reasons.append(f"AI Analysis: Model calculated risk score of {ai_score}/100")

        # 3. Final Calculation
        final_score = (heuristic_score + ai_score) / 2

        classification = "Safe"
        if final_score >= 50:
            classification = "Phishing"
        elif final_score >= 20:
            classification = "Suspicious"

        return {
            "classification": classification,
            "confidence_score": int(final_score),
            "reasons": reasons
        }