@app.route("/dashboard")
@login_required
def dashboard():
    if current_user.role == "admin":
        return render_template("dashboard_admin.html", user=current_user)
    else:
        return render_template("dashboard_user.html", user=current_user)
