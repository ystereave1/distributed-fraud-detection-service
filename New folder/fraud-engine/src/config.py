from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    APP_NAME: str = "Fraud Detection Engine"
    DEBUG: bool = False
    
    # Redis Configuration
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_DB: int = 0
    REDIS_PASSWORD: str = ""

    # Fraud thresholds
    BLOCK_THRESHOLD: float = 70.0
    CHALLENGE_THRESHOLD: float = 30.0
    
    class Config:
        env_file = ".env"

settings = Settings()
