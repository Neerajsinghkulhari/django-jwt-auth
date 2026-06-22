from django.conf import settings
from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.utils import timezone
from django.utils.html import strip_tags
from rest_framework.response import Response
from rest_framework.views import exception_handler
from rest_framework import status

from .models import EmailVerificationToken, PasswordResetToken


def get_client_ip(request):
    """Extracts the real client IP from request headers."""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')


def create_email_verification_token(user):
    """Creates a new email verification token (invalidates old ones)."""
    EmailVerificationToken.objects.filter(user=user, is_used=False).update(is_used=True)
    expiry = timezone.now() + timezone.timedelta(hours=settings.EMAIL_VERIFICATION_EXPIRY_HOURS)
    return EmailVerificationToken.objects.create(user=user, expires_at=expiry)


def create_password_reset_token(user, ip_address=None):
    """Creates a new password reset token (invalidates old ones)."""
    PasswordResetToken.objects.filter(user=user, is_used=False).update(is_used=True)
    expiry = timezone.now() + timezone.timedelta(hours=settings.PASSWORD_RESET_EXPIRY_HOURS)
    return PasswordResetToken.objects.create(user=user, expires_at=expiry, ip_address=ip_address)


def send_verification_email(user, token):
    """Sends the email verification email with HTML template."""
    verification_url = f"{settings.FRONTEND_URL}/verify-email?token={token.token}"
    context = {
        'user': user,
        'verification_url': verification_url,
        'expiry_hours': settings.EMAIL_VERIFICATION_EXPIRY_HOURS,
        'site_name': 'JWT Auth System',
    }
    try:
        html_message = render_to_string('authentication/email_verification.html', context)
        plain_message = strip_tags(html_message)
        send_mail(
            subject='Verify Your Email Address',
            message=plain_message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[user.email],
            html_message=html_message,
            fail_silently=False,
        )
        return True
    except Exception as e:
        print(f"[EMAIL ERROR] Failed to send verification email to {user.email}: {e}")
        return False


def send_password_reset_email(user, token):
    """Sends the password reset email with HTML template."""
    reset_url = f"{settings.FRONTEND_URL}/reset-password?token={token.token}"
    context = {
        'user': user,
        'reset_url': reset_url,
        'expiry_hours': settings.PASSWORD_RESET_EXPIRY_HOURS,
        'site_name': 'JWT Auth System',
    }
    try:
        html_message = render_to_string('authentication/password_reset.html', context)
        plain_message = strip_tags(html_message)
        send_mail(
            subject='Reset Your Password',
            message=plain_message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[user.email],
            html_message=html_message,
            fail_silently=False,
        )
        return True
    except Exception as e:
        print(f"[EMAIL ERROR] Failed to send password reset email to {user.email}: {e}")
        return False


def send_password_changed_notification(user):
    """Notifies user when their password was changed."""
    context = {
        'user': user,
        'site_name': 'JWT Auth System',
        'timestamp': timezone.now().strftime('%Y-%m-%d %H:%M UTC'),
    }
    try:
        html_message = render_to_string('authentication/password_changed.html', context)
        plain_message = strip_tags(html_message)
        send_mail(
            subject='Your Password Was Changed',
            message=plain_message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[user.email],
            html_message=html_message,
            fail_silently=True,
        )
    except Exception:
        pass  # Non-critical notification


def custom_exception_handler(exc, context):
    """
    Custom exception handler for consistent error response format.
    Returns: { "success": false, "message": "...", "errors": {...} }
    """
    response = exception_handler(exc, context)

    if response is not None:
        error_data = {
            'success': False,
            'message': 'An error occurred.',
            'errors': {},
        }

        if isinstance(response.data, dict):
            if 'detail' in response.data:
                error_data['message'] = str(response.data['detail'])
            else:
                error_data['message'] = 'Validation failed.'
                error_data['errors'] = response.data
        elif isinstance(response.data, list):
            error_data['message'] = response.data[0] if response.data else 'Error'
        else:
            error_data['message'] = str(response.data)

        response.data = error_data

    return response


def success_response(data=None, message='Success', status_code=status.HTTP_200_OK):
    """Standardized success response wrapper."""
    response_data = {'success': True, 'message': message}
    if data is not None:
        response_data['data'] = data
    return Response(response_data, status=status_code)
