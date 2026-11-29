import tkinter as tk


def show_role_selection(root, on_select, bg, card, green, text, muted):
    for widget in root.winfo_children():
        widget.destroy()

    root.title("AXION AI - Select Role")
    root.geometry("560x650")
    root.configure(bg=bg)
    root.resizable(False, False)

    panel = tk.Frame(root, bg=card, padx=35, pady=35)
    panel.pack(fill="both", expand=True, padx=40, pady=35)

    tk.Label(
        panel, text="AXION AI",
        font=("Segoe UI", 29, "bold"),
        bg=card, fg=green
    ).pack(pady=(15, 5))

    tk.Label(
        panel, text="INTELLIGENT SECURITY SYSTEM",
        font=("Segoe UI", 10, "bold"),
        bg=card, fg=text
    ).pack(pady=(0, 30))

    tk.Label(
        panel, text="SELECT YOUR ROLE",
        font=("Segoe UI", 16, "bold"),
        bg=card, fg=text
    ).pack(pady=(0, 10))

    tk.Label(
        panel, text="Choose your authorized access portal",
        font=("Segoe UI", 10),
        bg=card, fg=muted
    ).pack(pady=(0, 25))

    roles = [
        ("ADMIN LOGIN", "ADMIN", green),
        ("SECURITY OFFICER LOGIN", "SECURITY_OFFICER", "#38bdf8"),
        ("VIEWER LOGIN", "VIEWER", "#fbbf24")
    ]

    for label, role, color in roles:
        tk.Button(
            panel,
            text=label,
            command=lambda r=role: on_select(r),
            bg=color,
            fg="#07111d",
            font=("Segoe UI", 11, "bold"),
            relief="flat",
            pady=14,
            cursor="hand2"
        ).pack(fill="x", pady=9)

    tk.Label(
        panel,
        text="AES-256-GCM  |  ROLE-BASED ACCESS CONTROL",
        font=("Segoe UI", 9),
        bg=card,
        fg=muted
    ).pack(pady=(30, 0))
