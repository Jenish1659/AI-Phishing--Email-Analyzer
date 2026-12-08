from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    # App info
    PROJECT_NAME: str = "AI Phishing Email Analyzer"
    VERSION: str = "1.0.0"
    DEBUG: bool = False
    
    # Server config
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    
    # SQLite Database
    BASE_DIR: Path = Path(__file__).resolve().parent.parent
    DATABASE_PATH: Path = BASE_DIR / "phishing_analyzer.db"
    
    # AI / LLM Configuration
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-1.5-flash"
    
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

settings = Settings()
