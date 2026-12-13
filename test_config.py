from app.core.config import settings

print("Application:", settings.app_name)
print("Environment:", settings.app_env)
print("Debug:", settings.debug)
print("Timeout:", settings.http_timeout)
print("NVD URL:", settings.nvd_api_base_url)