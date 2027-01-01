from service import app, client


@app.post("/generate")
def generate(items: list[str], limit: int):
    results = []
    for item in items:
        results.append(
            client.chat.completions.create(
                model="example-model",
                messages=[{"role": "user", "content": item}],
                max_tokens=limit,
            )
        )
    return results
