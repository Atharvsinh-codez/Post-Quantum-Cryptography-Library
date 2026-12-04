from django.urls import path

from secure import views

urlpatterns = [
    path("api/keys", views.public_keys),
    path("api/messages", views.receive),
]
