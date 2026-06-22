from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.utils import timezone
from rest_framework import serializers
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from rest_framework_simplejwt.tokens import RefreshToken

from .models import UserProfile, PasswordResetToken, EmailVerificationToken

User = get_user_model()


class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    """Extends JWT payload with additional user info."""

    @classmethod
    def get_token(cls, user):
        token = super().get_token(user)
        token['email'] = user.email
        token['full_name'] = user.full_name
        token['is_email_verified'] = user.is_email_verified
        return token

    def validate(self, attrs):
        # Check account lock before proceeding
        try:
            user = User.objects.get(email=attrs.get('email', '').lower())
            if user.is_locked:
                raise serializers.ValidationError(
                    'Account is temporarily locked due to too many failed login attempts. '
                    'Please try again after 15 minutes.'
                )
        except User.DoesNotExist:
            pass  # Will fail in super().validate with generic error

        try:
            data = super().validate(attrs)
            user = self.user

            if not user.is_email_verified:
                raise serializers.ValidationError(
                    'Email address is not verified. Please check your inbox.'
                )

            user.reset_failed_attempts()

            data['user'] = {
                'id': str(user.id),
                'email': user.email,
                'full_name': user.full_name,
                'is_email_verified': user.is_email_verified,
            }
            return data

        except serializers.ValidationError:
            # Increment failed attempt on wrong credentials
            try:
                user = User.objects.get(email=attrs.get('email', '').lower())
                user.increment_failed_attempts()
            except User.DoesNotExist:
                pass
            raise


class UserRegistrationSerializer(serializers.ModelSerializer):
    """Handles new user registration with password confirmation."""
    password = serializers.CharField(write_only=True, validators=[validate_password])
    confirm_password = serializers.CharField(write_only=True)

    class Meta:
        model = User
        fields = ['email', 'first_name', 'last_name', 'password', 'confirm_password']
        extra_kwargs = {
            'first_name': {'required': True, 'min_length': 2},
            'last_name': {'required': True, 'min_length': 2},
        }

    def validate_email(self, value):
        if User.objects.filter(email=value.lower()).exists():
            raise serializers.ValidationError('A user with this email already exists.')
        return value.lower()

    def validate(self, attrs):
        if attrs['password'] != attrs.pop('confirm_password'):
            raise serializers.ValidationError({'confirm_password': 'Passwords do not match.'})
        return attrs

    def create(self, validated_data):
        user = User.objects.create_user(**validated_data)
        UserProfile.objects.create(user=user)
        return user


class UserProfileSerializer(serializers.ModelSerializer):
    """Read-only user profile data."""
    full_name = serializers.ReadOnlyField()
    profile = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = ['id', 'email', 'first_name', 'last_name', 'full_name',
                  'is_email_verified', 'date_joined', 'profile']
        read_only_fields = ['id', 'email', 'is_email_verified', 'date_joined']

    def get_profile(self, obj):
        try:
            profile = obj.profile
            return {
                'bio': profile.bio,
                'phone_number': profile.phone_number,
                'avatar': profile.avatar.url if profile.avatar else None,
            }
        except UserProfile.DoesNotExist:
            return None


class UserProfileUpdateSerializer(serializers.ModelSerializer):
    """Handles user profile update including nested profile fields."""
    bio = serializers.CharField(source='profile.bio', required=False, allow_blank=True)
    phone_number = serializers.CharField(source='profile.phone_number', required=False, allow_blank=True)
    avatar = serializers.ImageField(source='profile.avatar', required=False)

    class Meta:
        model = User
        fields = ['first_name', 'last_name', 'bio', 'phone_number', 'avatar']

    def update(self, instance, validated_data):
        profile_data = validated_data.pop('profile', {})
        instance.first_name = validated_data.get('first_name', instance.first_name)
        instance.last_name = validated_data.get('last_name', instance.last_name)
        instance.save()

        profile, _ = UserProfile.objects.get_or_create(user=instance)
        for attr, value in profile_data.items():
            setattr(profile, attr, value)
        profile.save()
        return instance


class PasswordChangeSerializer(serializers.Serializer):
    """Handles in-session password change."""
    old_password = serializers.CharField(write_only=True)
    new_password = serializers.CharField(write_only=True, validators=[validate_password])
    confirm_new_password = serializers.CharField(write_only=True)

    def validate_old_password(self, value):
        user = self.context['request'].user
        if not user.check_password(value):
            raise serializers.ValidationError('Current password is incorrect.')
        return value

    def validate(self, attrs):
        if attrs['new_password'] != attrs['confirm_new_password']:
            raise serializers.ValidationError(
                {'confirm_new_password': 'New passwords do not match.'}
            )
        if attrs['old_password'] == attrs['new_password']:
            raise serializers.ValidationError(
                {'new_password': 'New password cannot be the same as the current password.'}
            )
        return attrs

    def save(self, **kwargs):
        user = self.context['request'].user
        user.set_password(self.validated_data['new_password'])
        user.save()
        return user


class PasswordResetRequestSerializer(serializers.Serializer):
    """Initiates password reset — only requires email."""
    email = serializers.EmailField()

    def validate_email(self, value):
        return value.lower()


class PasswordResetConfirmSerializer(serializers.Serializer):
    """Completes password reset with token + new password."""
    token = serializers.UUIDField()
    new_password = serializers.CharField(write_only=True, validators=[validate_password])
    confirm_new_password = serializers.CharField(write_only=True)

    def validate(self, attrs):
        if attrs['new_password'] != attrs['confirm_new_password']:
            raise serializers.ValidationError(
                {'confirm_new_password': 'Passwords do not match.'}
            )
        try:
            token_obj = PasswordResetToken.objects.select_related('user').get(
                token=attrs['token']
            )
        except PasswordResetToken.DoesNotExist:
            raise serializers.ValidationError({'token': 'Invalid or expired token.'})

        if not token_obj.is_valid:
            raise serializers.ValidationError({'token': 'Token has expired or already been used.'})

        attrs['token_obj'] = token_obj
        return attrs

    def save(self):
        token_obj = self.validated_data['token_obj']
        user = token_obj.user
        user.set_password(self.validated_data['new_password'])
        user.save()
        token_obj.is_used = True
        token_obj.save()
        # Invalidate all other reset tokens for this user
        PasswordResetToken.objects.filter(user=user, is_used=False).update(is_used=True)
        return user


class EmailVerificationSerializer(serializers.Serializer):
    """Verifies email address from token."""
    token = serializers.UUIDField()

    def validate_token(self, value):
        try:
            token_obj = EmailVerificationToken.objects.select_related('user').get(token=value)
        except EmailVerificationToken.DoesNotExist:
            raise serializers.ValidationError('Invalid verification token.')
        if not token_obj.is_valid:
            raise serializers.ValidationError('Token has expired or already been used.')
        return token_obj

    def save(self):
        token_obj = self.validated_data['token']
        user = token_obj.user
        user.is_email_verified = True
        user.is_active = True
        user.save(update_fields=['is_email_verified', 'is_active'])
        token_obj.is_used = True
        token_obj.save()
        return user


class ResendVerificationSerializer(serializers.Serializer):
    """Re-sends email verification link."""
    email = serializers.EmailField()

    def validate_email(self, value):
        value = value.lower()
        try:
            user = User.objects.get(email=value)
            if user.is_email_verified:
                raise serializers.ValidationError('This email is already verified.')
            self.user = user
        except User.DoesNotExist:
            # Do not reveal if email exists (security best practice)
            self.user = None
        return value


class LogoutSerializer(serializers.Serializer):
    """Blacklists the refresh token on logout."""
    refresh_token = serializers.CharField()

    def validate_refresh_token(self, value):
        try:
            token = RefreshToken(value)
            self.token = token
        except Exception:
            raise serializers.ValidationError('Invalid or expired refresh token.')
        return value

    def save(self):
        self.token.blacklist()
