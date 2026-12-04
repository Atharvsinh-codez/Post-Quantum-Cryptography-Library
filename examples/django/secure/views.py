import json

from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from pqckit import PQC, PQCError

from .keys import MESSAGE_CONTEXT, server_keys


@require_GET
def public_keys(request):
    keys = server_keys()
    return JsonResponse({"encryptionKey": keys["encryption"]["public"], "signingKey": keys["signing"]["public"]})


# This is a JSON API used by non-browser clients and fetch(); add your usual authentication.
@csrf_exempt
@require_POST
def receive(request):
    keys = server_keys()
    try:
        ciphertext = json.loads(request.body).get("ciphertext", "")
        body = PQC.decrypt_json(ciphertext, keys["encryption"]["private"], context=MESSAGE_CONTEXT)
    except PQCError as error:
        return JsonResponse({"error": error.code}, status=400)
    except (ValueError, AttributeError):
        return JsonResponse({"error": "INVALID_INPUT"}, status=400)
    receipt = json.dumps({"received": body, "at": timezone.now().isoformat()})
    return JsonResponse({"receipt": receipt, "signature": PQC.sign(receipt, keys["signing"]["private"])})
