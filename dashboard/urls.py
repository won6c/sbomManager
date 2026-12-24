from django.contrib.auth.views import LoginView, LogoutView
from django.urls import path

from scans import views

urlpatterns = [
    path("", views.index, name="index"),
    path("scan/<int:pk>/", views.detail, name="scan"),
    path("scan/<int:pk>/review/", views.review, name="review"),
    path("login/", LoginView.as_view(template_name="scans/login.html"), name="login"),
    path("logout/", LogoutView.as_view(), name="logout"),
    path("style.css", views.style, name="style"),
]
