from django.contrib.auth import get_user_model
from drf_spectacular.utils import extend_schema, OpenApiResponse
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.views import APIView
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from rest_framework_simplejwt.exceptions import TokenError

from .serializers import (
    UserRegistrationSerializer,
    UserProfileSerializer,
    UserProfileUpdateSerializer,
    PasswordChangeSerializer,
    PasswordResetRequestSerializer,
    PasswordResetConfirmSerializer,
    EmailVerificationSerializer,
    ResendVerificationSerializer,
    LogoutSerializer,
)
from .throttles import AuthRateThrottle, PasswordResetRateThrottle
from .utils import (
    create_email_verification_token,
    create_password_reset_token,
    send_verification_email,
    send_password_reset_email,
    send_password_changed_notification,
    get_client_ip,
    success_response,
)

User = get_user_model()


class RegisterView(APIView):
    """
    POST /api/v1/auth/register/
    Register a new user and send email verification link.
    """
    permission_classes = [AllowAny]
    throttle_classes = [AuthRateThrottle]

    @extend_schema(
        tags=['Auth'],
        request=UserRegistrationSerializer,
        responses={
            201: OpenApiResponse(description='User registered. Verification email sent.'),
            400: OpenApiResponse(description='Validation errors'),
        },
        summary='Register a new user',
    )
    def post(self, request):
        serializer = UserRegistrationSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()

        token = create_email_verification_token(user)
        send_verification_email(user, token)

        return success_response(
            data={'email': user.email},
            message='Registration successful. Please check your email to verify your account.',
            status_code=status.HTTP_201_CREATED,
        )


class VerifyEmailView(APIView):
    """
    POST /api/v1/auth/verify-email/
    Verify user email with the token from the verification link.
    """
    permission_classes = [AllowAny]

    @extend_schema(
        tags=['Auth'],
        request=EmailVerificationSerializer,
        summary='Verify email address',
    )
    def post(self, request):
        serializer = EmailVerificationSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return success_response(message='Email verified successfully. You can now log in.')


class ResendVerificationEmailView(APIView):
    """
    POST /api/v1/auth/resend-verification/
    Resend the email verification link.
    """
    permission_classes = [AllowAny]
    throttle_classes = [PasswordResetRateThrottle]

    @extend_schema(tags=['Auth'], request=ResendVerificationSerializer, summary='Resend verification email')
    def post(self, request):
        serializer = ResendVerificationSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        # Always return success to avoid user enumeration
        if hasattr(serializer, 'user') and serializer.user:
            token = create_email_verification_token(serializer.user)
            send_verification_email(serializer.user, token)

        return success_response(
            message='If the email exists and is unverified, a new verification link has been sent.'
        )


class CustomTokenObtainPairView(TokenObtainPairView):
    """
    POST /api/v1/auth/login/
    Obtain JWT access + refresh tokens.
    """
    throttle_classes = [AuthRateThrottle]

    @extend_schema(tags=['Auth'], summary='Login — obtain JWT tokens')
    def post(self, request, *args, **kwargs):
        return super().post(request, *args, **kwargs)


class CustomTokenRefreshView(TokenRefreshView):
    """
    POST /api/v1/auth/token/refresh/
    Refresh the JWT access token using a valid refresh token.
    """
    @extend_schema(tags=['Token'], summary='Refresh access token')
    def post(self, request, *args, **kwargs):
        return super().post(request, *args, **kwargs)


class LogoutView(APIView):
    """
    POST /api/v1/auth/logout/
    Blacklist the refresh token to invalidate the session.
    """
    permission_classes = [IsAuthenticated]

    @extend_schema(tags=['Auth'], request=LogoutSerializer, summary='Logout — blacklist refresh token')
    def post(self, request):
        serializer = LogoutSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            serializer.save()
        except TokenError:
            return success_response(message='Token already invalidated.')
        return success_response(message='Logged out successfully.')


class UserProfileView(APIView):
    """
    GET  /api/v1/auth/profile/  — Retrieve current user's profile
    PATCH /api/v1/auth/profile/ — Update current user's profile
    """
    permission_classes = [IsAuthenticated]

    @extend_schema(tags=['Profile'], responses=UserProfileSerializer, summary='Get user profile')
    def get(self, request):
        serializer = UserProfileSerializer(request.user)
        return success_response(data=serializer.data)

    @extend_schema(tags=['Profile'], request=UserProfileUpdateSerializer, summary='Update user profile')
    def patch(self, request):
        serializer = UserProfileUpdateSerializer(
            request.user, data=request.data, partial=True, context={'request': request}
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        updated = UserProfileSerializer(request.user)
        return success_response(data=updated.data, message='Profile updated successfully.')


class PasswordChangeView(APIView):
    """
    POST /api/v1/auth/password/change/
    Change password while authenticated (requires current password).
    """
    permission_classes = [IsAuthenticated]

    @extend_schema(tags=['Password'], request=PasswordChangeSerializer, summary='Change password')
    def post(self, request):
        serializer = PasswordChangeSerializer(data=request.data, context={'request': request})
        serializer.is_valid(raise_exception=True)
        serializer.save()
        send_password_changed_notification(request.user)
        return success_response(message='Password changed successfully. Please log in again.')


class PasswordResetRequestView(APIView):
    """
    POST /api/v1/auth/password/reset/
    Request a password reset email. Always returns 200 to prevent user enumeration.
    """
    permission_classes = [AllowAny]
    throttle_classes = [PasswordResetRateThrottle]

    @extend_schema(
        tags=['Password'],
        request=PasswordResetRequestSerializer,
        summary='Request password reset email',
    )
    def post(self, request):
        serializer = PasswordResetRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        try:
            user = User.objects.get(email=serializer.validated_data['email'])
            if user.is_active and user.is_email_verified:
                token = create_password_reset_token(user, ip_address=get_client_ip(request))
                send_password_reset_email(user, token)
        except User.DoesNotExist:
            pass  # Silently ignore — don't reveal if email exists

        return success_response(
            message='If the email address is registered, a password reset link has been sent.'
        )


class PasswordResetConfirmView(APIView):
    """
    POST /api/v1/auth/password/reset/confirm/
    Complete password reset using the token from the reset email.
    """
    permission_classes = [AllowAny]

    @extend_schema(
        tags=['Password'],
        request=PasswordResetConfirmSerializer,
        summary='Confirm password reset',
    )
    def post(self, request):
        serializer = PasswordResetConfirmSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        send_password_changed_notification(user)
        return success_response(message='Password reset successfully. You can now log in.')


class UserSessionsView(APIView):
    """
    GET    /api/v1/auth/sessions/   — List active sessions
    DELETE /api/v1/auth/sessions/   — Revoke all other sessions
    """
    permission_classes = [IsAuthenticated]

    @extend_schema(tags=['Auth'], summary='List active sessions')
    def get(self, request):
        from .models import ActiveSession
        sessions = ActiveSession.objects.filter(
            user=request.user, is_active=True
        ).values('id', 'ip_address', 'device_info', 'created_at', 'last_used')
        return success_response(data=list(sessions))

    @extend_schema(tags=['Auth'], summary='Revoke all other sessions')
    def delete(self, request):
        from .models import ActiveSession
        current_jti = request.auth.get('jti') if request.auth else None
        ActiveSession.objects.filter(
            user=request.user, is_active=True
        ).exclude(jti=current_jti).update(is_active=False)
        return success_response(message='All other sessions have been revoked.')
