def restrict_delegation(request):
    request["audience"] = "https://billing.example.org"
    request["scope"] = "billing:read"
    return request
