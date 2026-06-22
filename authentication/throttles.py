from rest_framework.throttling import AnonRateThrottle, UserRateThrottle


class AuthRateThrottle(AnonRateThrottle):
    """Strict throttle for login and registration endpoints."""
    scope = 'auth'


class PasswordResetRateThrottle(AnonRateThrottle):
    """Very strict throttle for password reset to prevent abuse."""
    scope = 'password_reset'


class UserBurstRateThrottle(UserRateThrottle):
    """Burst rate limit for authenticated users."""
    scope = 'user'
