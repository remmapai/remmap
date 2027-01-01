from service import app, client


@app.post("/generate")
def generate(items: list[str], limit: int):
    if len(items) > 5:
        raise ValueError("too many items")
    results = []
    for item in items:
        results.append(
            client.chat.completions.create(
                model="example-model",
                messages=[{"role": "user", "content": item}],
                max_tokens=min(limit, 500),
            )
        )
    return results
