import marimo
app = marimo.App()

@app.cell
def _():
    total = sum(range(10))
    print("total", total)
    return (total,)

if __name__ == "__main__":
    app.run()
