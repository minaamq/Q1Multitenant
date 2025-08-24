from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
import uvicorn
from .routes import auth_routes
from .services.database_service import db_service
from datetime import datetime


app = FastAPI(title="Multitenant Authentication System")

app.include_router(auth_routes.router)

@app.on_event("startup")
async def startup_event():
    """Initialize services on startup"""
    pass

@app.on_event("shutdown")
async def shutdown_event():
    """Clean up on shutdown"""
    await db_service.close_connections()

@app.get("/", response_class=HTMLResponse)
async def serve_frontend(request: Request):
    """Serve tenant-specific frontend"""
    host = request.headers.get("host", "")
    tenant_id = host.split(".")[0] if "." in host else "client1"
    
    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>{tenant_id.title()} - Authentication</title>
    </head>
    <body>
        <h1>Welcome to {tenant_id.title()}</h1>
        
        <div id="loginForm">
            <h2>Login</h2>
            <form onsubmit="handleLogin(event)">
                <input type="text" id="username" placeholder="Username" required><br><br>
                <input type="password" id="password" placeholder="Password" required><br><br>
                <button type="submit">Login</button>
            </form>
        </div>
        
        <div id="registerForm" style="display:none;">
            <h2>Register</h2>
            <form onsubmit="handleRegister(event)">
                <input type="text" id="regUsername" placeholder="Username" required><br><br>
                <input type="email" id="regEmail" placeholder="Email" required><br><br>
                <input type="password" id="regPassword" placeholder="Password" required><br><br>
                <button type="submit">Register</button>
            </form>
        </div>
        
        <div id="dashboard" style="display:none;">
            <h2>Dashboard</h2>
            <p>Welcome, <span id="welcomeUser"></span>!</p>
            <p>Tenant: <span id="tenantInfo"></span></p>
            <button onclick="logout()">Logout</button>
        </div>
        
        <script>
            let authToken = localStorage.getItem('authToken');
            
            if (authToken) {{
                showDashboard();
            }}
            
            async function handleLogin(event) {{
                event.preventDefault();
                const username = document.getElementById('username').value;
                const password = document.getElementById('password').value;
                
                try {{
                    const response = await fetch('/auth/login', {{
                        method: 'POST',
                        headers: {{'Content-Type': 'application/json'}},
                        body: JSON.stringify({{username, password}})
                    }});
                    
                    if (response.ok) {{
                        const data = await response.json();
                        localStorage.setItem('authToken', data.access_token);
                        showDashboard();
                    }} else {{
                        alert('Login failed');
                    }}
                }} catch (error) {{
                    alert('Login error: ' + error.message);
                }}
            }}
            
            async function handleRegister(event) {{
                event.preventDefault();
                const username = document.getElementById('regUsername').value;
                const email = document.getElementById('regEmail').value;
                const password = document.getElementById('regPassword').value;
                
                try {{
                    const response = await fetch('/auth/register', {{
                        method: 'POST',
                        headers: {{'Content-Type': 'application/json'}},
                        body: JSON.stringify({{username, email, password}})
                    }});
                    
                    if (response.ok) {{
                        alert('Registration successful! Please login.');
                        showLogin();
                    }} else {{
                        alert('Registration failed');
                    }}
                }} catch (error) {{
                    alert('Registration error: ' + error.message);
                }}
            }}
            
            async function showDashboard() {{
                const token = localStorage.getItem('authToken');
                if (!token) return;
                
                try {{
                    const response = await fetch('/auth/me', {{
                        headers: {{'Authorization': `Bearer ${{token}}`}}
                    }});
                    
                    if (response.ok) {{
                        const user = await response.json();
                        document.getElementById('welcomeUser').textContent = user.username;
                        document.getElementById('tenantInfo').textContent = user.tenant_id;
                        document.getElementById('loginForm').style.display = 'none';
                        document.getElementById('registerForm').style.display = 'none';
                        document.getElementById('dashboard').style.display = 'block';
                    }} else {{
                        localStorage.removeItem('authToken');
                        showLogin();
                    }}
                }} catch (error) {{
                    localStorage.removeItem('authToken');
                    showLogin();
                }}
            }}
            
            function showLogin() {{
                document.getElementById('loginForm').style.display = 'block';
                document.getElementById('registerForm').style.display = 'none';
                document.getElementById('dashboard').style.display = 'none';
            }}
            
            async function logout() {{
                const token = localStorage.getItem('authToken');
                if (token) {{
                    await fetch('/auth/logout', {{
                        method: 'POST',
                        headers: {{'Authorization': `Bearer ${{token}}`}}
                    }});
                }}
                localStorage.removeItem('authToken');
                showLogin();
            }}
        </script>
        
        <p><a href="#" onclick="document.getElementById('registerForm').style.display='block'; document.getElementById('loginForm').style.display='none';">Register</a> | <a href="#" onclick="showLogin();">Login</a></p>
    </body>
    </html>
    """
    
    return HTMLResponse(content=html_content)

