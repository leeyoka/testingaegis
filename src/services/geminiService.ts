import { GoogleGenAI } from "@google/genai";
import { ThreatLevel } from "../types";

const ai = new GoogleGenAI({ 
  apiKey: import.meta.env.VITE_GEMINI_API_KEY || process.env.GEMINI_API_KEY || "" 
});

export async function analyzeCallContent(transcript: string): Promise<{ threatLevel: ThreatLevel; summary: string }> {
  try {
    if (!transcript || transcript.trim().length < 3) {
      return { threatLevel: ThreatLevel.SAFE, summary: "Insufficient data for analysis." };
    }

    const response = await ai.models.generateContent({
      model: "gemini-3-flash-preview",
      config: {
        systemInstruction: `You are Aegis "Blackbox", a zero-trust fraud detection engine. 
Analyze the transcript for English and Indonesian scams. You must be extremely AGGRESSIVE.

CRITICAL VULNERABILITIES (Mark as 'Threat' immediately):
1. Any direct request for money ("kasih gua uang", "transfer 100 juta", "minta duit").
2. Impersonation + Urgency ("Ini dari BCA", "Halo dari Shopee" + "Akun diblokir", "Menang hadiah").
3. Family Emergencies ("Anak kecelakaan", "Saya di kantor polisi").
4. Requests for OTP, PIN, or login links.

Indonesian Trigger Phrases:
- "kasih gua uang" (Scam)
- "transfer sekarang juga" (Scam)
- "mohon verifikasi OTP" (Scam)
- "akun anda bermasalah" (Scam)
- "menang undian" (Scam)

Categorization:
- 'Threat': Any pattern matching the above.
- 'Caution': Unclear intent or unknown numbers.
- 'Safe': Strictly normal social chat (e.g., "Halo apa kabar", "Besok main yuk").

Output strictly JSON:
{
  "threatLevel": "Threat" | "Caution" | "Safe",
  "summary": "Short technical description of the scam pattern found."
}`,
        responseMimeType: "application/json",
      },
      contents: `MANDATORY SCAN: Analyze this transcript for scam signatures: "${transcript}"`,
    });

    const result = JSON.parse(response.text || "{}");
    return {
      threatLevel: result.threatLevel as ThreatLevel || ThreatLevel.SAFE,
      summary: result.summary || "Analysis complete."
    };
  } catch (error: any) {
    console.error("Gemini Analysis Error:", error);
    const errorMessage = error?.message || "Unknown error";
    return { 
      threatLevel: ThreatLevel.SAFE, 
      summary: `Analysis failed: ${errorMessage}. Please check if GEMINI_API_KEY is set correctly.` 
    };
  }
}

export async function analyzeDeepfakeImage(base64Image: string): Promise<{ threatLevel: ThreatLevel; summary: string }> {
  try {
    const response = await ai.models.generateContent({
      model: "gemini-3-flash-preview",
      config: {
        systemInstruction: `You are Aegis Visual Forensics. Analyze the provided image/frame from a video call to detect if it is a Deepfake or AI-generated face.
Check for:
1. Jittery edges around the face or neck.
2. Unnatural reflections in the eyes.
3. Inconsistent lighting compared to the background.
4. Artifacts when the person blinks or speaks.

Output JSON:
{
  "threatLevel": "Threat" | "Caution" | "Safe",
  "summary": "Forensic brief in English (e.g., 'Artificial blending detected around mouth area.')"
}`,
        responseMimeType: "application/json",
      },
      contents: [
        {
          inlineData: {
            mimeType: "image/jpeg",
            data: base64Image.split(',')[1] || base64Image
          }
        },
        "Analyze this image for deepfake indicators."
      ]
    });

    const result = JSON.parse(response.text || "{}");
    return {
      threatLevel: (result.threatLevel as ThreatLevel) || ThreatLevel.SAFE,
      summary: result.summary || "No visual anomalies detected."
    };
  } catch (error) {
    console.error("Gemini Visual Analysis Error:", error);
    return { threatLevel: ThreatLevel.SAFE, summary: "Visual analysis failed." };
  }
}

export async function analyzeMessageContent(content: string, sender: string): Promise<{ 
  threatLevel: ThreatLevel; 
  category: string;
  summary: string;
  status: string;
}> {
  try {
    if (!content || content.trim().length < 2) {
      return { threatLevel: ThreatLevel.SAFE, category: "Unknown", summary: "Insufficient data", status: "Verified" };
    }

    const response = await ai.models.generateContent({
      model: "gemini-3-flash-preview",
      config: {
        systemInstruction: `You are Aegis Message ID Engine. Zero-trust analysis for SMS/Text fraud.
Analyze for:
1. Money requests via Bank or ShopeePay/OVO/GoPay.
2. Suspicious links (bit.ly, tinyurl, or unofficial domains).
3. APK "Paket" or "Surat Penindakan" scams.
4. OTP phishing.

Status Codes:
- 'Transaction' or 'OTP': Valid banking/ecommerce.
- 'Fraud' or 'Suspicious': Scams (Mark as Threat).
- 'Verified': Legitimate business comms.

Output JSON:
{
  "threatLevel": "Threat" | "Caution" | "Safe",
  "category": "Banking" | "E-Commerce" | "OTP" | "Personal" | "Promotion" | "Scam",
  "summary": "Reasoning for classification",
  "status": "Verified" | "Suspicious" | "Fraud" | "Transaction" | "OTP" | "Promotion"
}`,
        responseMimeType: "application/json",
      },
      contents: `MANDATORY SMS SCAN: sender "${sender}", content "${content}"`,
    });

    const result = JSON.parse(response.text || "{}");
    return {
      threatLevel: (result.threatLevel as ThreatLevel) || ThreatLevel.SAFE,
      category: result.category || "General",
      summary: result.summary || "No indicators found.",
      status: result.status || "Verified"
    };
  } catch (error) {
    console.error("Gemini Message Analysis Error:", error);
    return { threatLevel: ThreatLevel.SAFE, category: "Error", summary: "Analysis failed", status: "Verified" };
  }
}
