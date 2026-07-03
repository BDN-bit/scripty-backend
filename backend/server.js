import express from "express";
import cors from "cors";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(cors()); // tighten to your app's domain before shipping, see README
app.use(express.json({ limit: "15mb" })); // manuscript photos can be a few MB

const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY;
if (!ANTHROPIC_API_KEY) {
  console.warn("WARNING: ANTHROPIC_API_KEY is not set. /api/transcribe will fail.");
}

const PROMPT = `You are an expert paleographer and historian helping a student read a handwritten historical document.

Look closely at the handwriting in this image and respond with ONLY valid JSON (no markdown fences, no preamble, no commentary) in exactly this structure:

{
  "transcription": "the full text rendered in clear modern spelling and punctuation, preserving line breaks with \\n where natural. Mark any word you cannot confidently read with [?]",
  "glossary": [{"term": "an archaic word, phrase, or reference", "explanation": "a short plain-English explanation of what it means and why it appears"}],
  "context": "2-4 sentences of historical context: roughly when and where this was likely written, and what kind of document it appears to be",
  "tags": ["tag1", "tag2", "tag3"]
}

Guidelines:
- The 3 tags should be short (2-4 words each), covering: (1) the historical era or period, (2) a notable person, place, or institution mentioned, and (3) the topic or type of document (e.g. "personal correspondence", "military record", "land deed").
- Include 2-6 glossary entries for the most confusing archaic terms, abbreviations, or references. If nothing is confusing, return an empty array.
- Do not invent content that is not plausibly in the image. If handwriting is illegible in places, say so honestly with [?].
- Keep the transcription faithful to structure (salutations, paragraphs, signature) where visible.`;

app.post("/api/transcribe", async (req, res) => {
  try {
    const { base64, mediaType } = req.body;
    if (!base64 || !mediaType) {
      return res.status(400).json({ error: "base64 and mediaType are required" });
    }

    const response = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": ANTHROPIC_API_KEY,
        "anthropic-version": "2023-06-01"
      },
      body: JSON.stringify({
        model: "claude-sonnet-4-6",
        max_tokens: 1000,
        messages: [
          {
            role: "user",
            content: [
              { type: "image", source: { type: "base64", media_type: mediaType, data: base64 } },
              { type: "text", text: PROMPT }
            ]
          }
        ]
      })
    });

    if (!response.ok) {
      const errText = await response.text();
      console.error("Anthropic API error:", errText);
      return res.status(502).json({ error: "Transcription service error" });
    }

    const data = await response.json();
    const textBlock = (data.content || []).map((b) => b.text || "").join("\n");
    const cleaned = textBlock.replace(/```json|```/g, "").trim();

    let parsed;
    try {
      parsed = JSON.parse(cleaned);
    } catch (e) {
      console.error("Failed to parse model output:", cleaned);
      return res.status(502).json({ error: "Could not parse transcription result" });
    }

    res.json(parsed);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Unexpected server error" });
  }
});

app.get("/health", (req, res) => res.json({ ok: true }));

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`Scripty backend listening on port ${PORT}`));
