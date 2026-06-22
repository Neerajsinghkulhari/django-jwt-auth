from django.urls import path
from .views import (
    RegisterView,
    VerifyEmailView,
    ResendVerificationEmailView,
    CustomTokenObtainPairView,
    CustomTokenRefreshView,
    LogoutView,
    UserProfileView,
    PasswordChangeView,
    PasswordResetRequestView,
    PasswordResetConfirmView,
    UserSessionsView,
)

app_name = 'authentication'

urlpatterns = [
    # ── Registration & Email Verification ──────────────────────────────────────
    path('register/', RegisterView.as_view(), name='register'),
    path('verify-email/', VerifyEmailView.as_view(), name='verify-email'),
    path('resend-verification/', ResendVerificationEmailView.as_view(), name='resend-verification'),

    # ── JWT Tokens ─────────────────────────────────────────────────────────────
    path('login/', CustomTokenObtainPairView.as_view(), name='login'),
    path('token/refresh/', CustomTokenRefreshView.as_view(), name='token-refresh'),
    path('logout/', LogoutView.as_view(), name='logout'),

    # ── Profile ────────────────────────────────────────────────────────────────
    path('profile/', UserProfileView.as_view(), name='profile'),

    # ── Password Management ────────────────────────────────────────────────────
    path('password/change/', PasswordChangeView.as_view(), name='password-change'),
    path('password/reset/', PasswordResetRequestView.as_view(), name='password-reset-request'),
    path('password/reset/confirm/', PasswordResetConfirmView.as_view(), name='password-reset-confirm'),

    # ── Sessions ───────────────────────────────────────────────────────────────
    path('sessions/', UserSessionsView.as_view(), name='sessions'),
]
