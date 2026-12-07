"""List Gemini models available to the configured API key."""
from google import genai

from config import GEMINI_API_KEY, GEMINI_MODEL


def main() -> None:
    if not GEMINI_API_KEY:
        raise SystemExit("GEMINI_API_KEY is missing. Configure your .env file.")

    client = genai.Client(api_key=GEMINI_API_KEY)
    try:
        print(f"Configured model: {GEMINI_MODEL}\n")
        for model in client.models.list():
            print(model.name, "-", getattr(model, "supported_actions", None))
    finally:
        client.close()


if __name__ == "__main__":
    main()
