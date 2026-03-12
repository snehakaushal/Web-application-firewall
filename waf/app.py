from flask import Flask, request, render_template, abort
from waf import waf_check

app = Flask(__name__)

@app.before_request
def firewall():
    ip = request.remote_addr
    data = " ".join(request.form.values())
    allowed, message = waf_check(ip, data)
    if not allowed:
        abort(403, message)

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        return "Login Successful"
    return render_template("login.html")

@app.route("/admin")
def admin():
    try:
        with open("logs.txt", "r") as f:
            logs = f.readlines()
    except:
        logs = []

    return render_template("admin.html", logs=logs)


if __name__ == "__main__":
    app.run(debug=True)
