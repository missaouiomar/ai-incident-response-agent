"""Small connectivity check for the configured Gemini model."""
from google import genai

from config import GEMINI_API_KEY, GEMINI_MODEL


def main() -> None:
    if not GEMINI_API_KEY:
        raise SystemExit("GEMINI_API_KEY is missing. Configure your .env file.")

    client = genai.Client(api_key=GEMINI_API_KEY)
    try:
        response = client.models.generate_content(
            model=GEMINI_MODEL,
            contents="Reply with the single word OK.",
        )
        print(response.text or "Gemini returned an empty response.")
    finally:
        client.close()


if __name__ == "__main__":
    main()
