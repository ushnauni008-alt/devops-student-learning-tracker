import sqlite3
import os
import hashlib
import hmac
import secrets
import base64

from starlette.middleware.sessions import SessionMiddleware

from urllib.parse import quote, unquote

from fastapi import FastAPI, Request, Form
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse


DATABASE = "learning_tracker.db"


TOPICS = {
    "Azure": [
        "Subscriptions",
        "Resource Groups",
        "Management Groups",
        "Azure Landing Zone",
        "Hub-and-Spoke Architecture",
        "Azure Virtual WAN",
        "Virtual Networks",
        "Subnets",
        "VNet Peering",
        "NSG",
        "ASG",
        "Route Tables / UDR",
        "NAT Gateway",
        "Azure Firewall",
        "Azure Bastion",
        "VPN Gateway",
        "ExpressRoute Basics",
        "BGP",
        "Private Endpoint",
        "Private Link",
        "Service Endpoint",
        "Private DNS Zones",
        "Azure DNS",
        "Azure Load Balancer",
        "Application Gateway",
        "Web Application Firewall",
        "Azure Front Door",
        "Azure App Service",
        "VNet Integration",
        "VNet Injection",
        "Storage Accounts",
        "Blob Storage",
        "File Storage",
        "Queue Storage",
        "Table Storage",
        "Storage Redundancy",
        "Azure Key Vault",
        "Managed Identity",
        "Service Principal",
        "Azure SQL",
        "Azure Database for PostgreSQL",
        "Database Delegated Subnet",
        "Azure Monitor",
        "Log Analytics",
        "Application Insights",
        "Alerts",
        "Azure Backup",
        "Disaster Recovery",
        "Availability Zones",
        "Availability Sets",
        "Virtual Machine Scale Sets",
        "Cost Management",
        "Tags",
        "Resource Locks",
        "Azure Policy",
        "Governance",
        "Dev / UAT / Prod Separation"
    ],

    "Microsoft Entra ID & IAM": [
        "Tenant",
        "Users",
        "Groups",
        "Enterprise Applications",
        "App Registrations",
        "Service Principals",
        "Managed Identities",
        "RBAC",
        "Built-in Roles",
        "Custom Roles",
        "Scope Hierarchy",
        "Least Privilege",
        "Privileged Identity Management",
        "MFA",
        "Conditional Access",
        "Workload Identity",
        "OIDC Federation",
        "Authentication vs Authorization",
        "User Offboarding",
        "Group-based Access"
    ],

    "Terraform": [
        "Infrastructure as Code",
        "Providers",
        "Resources",
        "Data Sources",
        "Variables",
        "Outputs",
        "Locals",
        "tfvars",
        "Modules",
        "Root Modules",
        "Child Modules",
        "count",
        "for_each",
        "depends_on",
        "Terraform State",
        "Remote State",
        "Azure Storage Backend",
        "State Locking",
        "Azure Blob Lease Locking",
        "State Recovery",
        "Backend Versioning",
        "terraform init",
        "terraform fmt",
        "terraform validate",
        "terraform plan",
        "terraform apply",
        "terraform destroy",
        "terraform import",
        "Import Blocks",
        "Moved Blocks",
        "State Drift",
        "Refresh Concepts",
        "Lifecycle",
        "ignore_changes",
        "prevent_destroy",
        "create_before_destroy",
        "Resource Replacement",
        "Terraform Workspaces",
        "Sensitive Variables",
        "Secrets Management",
        "Terraform Security",
        "TFLint",
        "tfsec",
        "Checkov",
        "Infracost",
        "Terraform in CI/CD"
    ],

    "Git & GitHub": [
        "git init",
        "git clone",
        "git status",
        "git add",
        "git commit",
        "git push",
        "git pull",
        "git fetch",
        "Branches",
        "git switch / checkout",
        "Merge",
        "Fast-forward Merge",
        "Three-way Merge",
        "Merge Conflicts",
        "Rebase",
        "Revert",
        "Reset",
        "Restore",
        "Stash",
        "Tags",
        "HEAD",
        "origin/main vs main",
        "merge-base",
        "rev-parse",
        "Branch Rename",
        "Feature Branches",
        "Pull Requests",
        "Code Review",
        "Branch Protection",
        "Repository Permissions",
        "CODEOWNERS",
        "GitHub Secrets",
        "GitHub Environments"
    ],

    "CI/CD": [
        "Continuous Integration",
        "Continuous Delivery",
        "Continuous Deployment",
        "Build",
        "Testing",
        "Packaging",
        "Artifacts",
        "Deployment",
        "Dev / UAT / Prod",
        "Manual Approvals",
        "Environment Gates",
        "Pipeline Variables",
        "Secrets",
        "Service Connections",
        "OIDC Authentication",
        "Rollback",
        "Hotfix",
        "Blue-Green Deployment",
        "Canary Deployment",
        "Rolling Deployment",
        "Progressive Delivery",
        "Pipeline Security"
    ],

    "GitHub Actions": [
        "Workflow",
        "YAML",
        "Events and Triggers",
        "Jobs",
        "Steps",
        "Actions",
        "Runners",
        "GitHub-hosted Runners",
        "Self-hosted Runners",
        "Secrets",
        "Variables",
        "Environments",
        "Matrix Strategy",
        "Artifacts",
        "Caching",
        "Workflow Permissions",
        "OIDC",
        "Azure Authentication",
        "Terraform Plan Pipeline",
        "Terraform Apply Pipeline",
        "Manual Approval",
        "Branch Conditions",
        "Pull Request Validation"
    ],

    "Azure DevOps": [
        "Organizations",
        "Projects",
        "Azure Repos",
        "Azure Boards",
        "Azure Pipelines",
        "Azure Artifacts",
        "Service Connections",
        "Variable Groups",
        "Secure Files",
        "Environments",
        "Agent Pools",
        "Microsoft-hosted Agents",
        "Self-hosted Agents",
        "YAML Pipelines",
        "Classic Pipelines",
        "Stages",
        "Jobs",
        "Steps",
        "Pipeline Templates",
        "Conditions",
        "Approvals",
        "Gates",
        "Branch Policies",
        "CI Triggers",
        "PR Triggers",
        "Deployment Jobs",
        "Pipeline Security",
        "Workload Identity Federation"
    ],

    "Docker": [
        "Docker Architecture",
        "Docker CLI",
        "Docker Daemon",
        "containerd",
        "runc",
        "Docker Images",
        "Docker Containers",
        "Image Layers",
        "Image Caching",
        "Dockerfile",
        "FROM",
        "RUN",
        "COPY",
        "ADD",
        "WORKDIR",
        "ENV",
        "EXPOSE",
        "CMD",
        "ENTRYPOINT",
        "docker build",
        "Image Tags",
        "Docker Hub",
        "Container Registries",
        "Port Mapping",
        "Bridge Networking",
        "User-defined Bridge Network",
        "Host Networking",
        "None Networking",
        "Docker DNS",
        "Container Names",
        "Volumes",
        "Bind Mounts",
        "Persistent Data",
        "Multi-stage Builds",
        "Layer Caching",
        "docker logs",
        "docker exec",
        "docker ps",
        "docker inspect",
        "docker cp",
        "Image vs Container",
        "Docker vs VM",
        "PID 1",
        "Foreground vs Background",
        "Attached vs Detached",
        "cgroups",
        "Namespaces",
        "Resource Limits"
    ],

    "Kubernetes & AKS": [
        "Cluster Architecture",
        "Control Plane",
        "Worker Nodes",
        "Pods",
        "ReplicaSets",
        "Deployments",
        "Services",
        "ClusterIP",
        "NodePort",
        "LoadBalancer Service",
        "Ingress",
        "ConfigMap",
        "Secrets",
        "Namespaces",
        "Labels",
        "Selectors",
        "Taints",
        "Tolerations",
        "Node Affinity",
        "Pod Affinity",
        "Resource Requests",
        "Resource Limits",
        "Liveness Probes",
        "Readiness Probes",
        "Startup Probes",
        "Pod Disruption Budget",
        "Horizontal Pod Autoscaler",
        "Rolling Updates",
        "Rollback",
        "CrashLoopBackOff",
        "ImagePullBackOff",
        "Pending Pods",
        "kubectl logs",
        "kubectl describe",
        "AKS Networking",
        "AKS Identities",
        "Azure Container Registry Integration"
    ],

    "Linux": [
        "Linux Filesystem",
        "pwd",
        "ls",
        "cd",
        "cat",
        "touch",
        "mkdir",
        "cp",
        "mv",
        "rm",
        "grep",
        "find",
        "chmod",
        "chown",
        "Users and Groups",
        "sudo",
        "Processes",
        "ps",
        "top",
        "kill",
        "systemctl",
        "Services",
        "journalctl",
        "Environment Variables",
        "Networking Commands",
        "curl",
        "wget",
        "ping",
        "ss / netstat",
        "dig",
        "nslookup",
        "Package Management",
        "apt",
        "SSH",
        "Linux Permissions",
        "System Logs"
    ],

    "Networking": [
        "OSI Model",
        "TCP/IP Model",
        "IP Addressing",
        "CIDR",
        "Subnetting",
        "Public IP",
        "Private IP",
        "Routing",
        "Default Gateway",
        "DNS",
        "DHCP",
        "TCP vs UDP",
        "Ports",
        "HTTP",
        "HTTPS",
        "TLS / SSL",
        "NAT",
        "Load Balancing",
        "Reverse Proxy",
        "Firewalls",
        "VPN",
        "BGP",
        "DNS Resolution",
        "Private DNS",
        "Hub-and-Spoke",
        "VNet Peering",
        "Transit Routing"
    ],

    "DevSecOps & Security": [
        "Shift Left",
        "SAST",
        "DAST",
        "SCA",
        "Secret Scanning",
        "Dependency Scanning",
        "Container Image Scanning",
        "IaC Scanning",
        "SonarQube",
        "Snyk",
        "Trivy",
        "Gitleaks",
        "Checkov",
        "tfsec",
        "TFLint",
        "Super-Linter",
        "Vulnerability Management",
        "Least Privilege",
        "Secrets Management",
        "Azure Key Vault",
        "Managed Identity",
        "OIDC",
        "Pipeline Security",
        "Software Supply Chain Security",
        "RBAC",
        "Zero Trust Basics"
    ],

    "Monitoring & SRE": [
        "Metrics",
        "Logs",
        "Traces",
        "Azure Monitor",
        "Log Analytics",
        "Application Insights",
        "Alerts",
        "Dashboards",
        "Health Checks",
        "Availability Monitoring",
        "HTTP 502 Troubleshooting",
        "HTTP 503 Troubleshooting",
        "SLI",
        "SLO",
        "SLA",
        "Incident Response",
        "Root Cause Analysis",
        "Post-Incident Review",
        "MTTR",
        "MTBF"
    ],

    "Python, FastAPI & APIs": [
        "Python Virtual Environments",
        "pip",
        "requirements.txt",
        "FastAPI",
        "Uvicorn",
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "API Endpoints",
        "JSON",
        "HTML",
        "CSS",
        "JavaScript",
        "Jinja2",
        "HTML Forms",
        "HTTP Request",
        "HTTP Response",
        "Redirects",
        "SQLite",
        "PostgreSQL",
        "Database CRUD",
        "HTTP Status Codes",
        "JWT Basics",
        "API Authentication",
        "REST Concepts",
        "SSL / HTTPS"
    ],

    "Architecture & Production": [
        "Monolith vs Microservices",
        "Three-tier Architecture",
        "High Availability",
        "Scalability",
        "Fault Tolerance",
        "Disaster Recovery",
        "RTO",
        "RPO",
        "Availability Zones",
        "Autoscaling",
        "Stateless vs Stateful",
        "Load Balancing",
        "Reverse Proxy",
        "API Management",
        "Caching",
        "Production Troubleshooting",
        "Deployment Strategies",
        "Environment Separation",
        "Architecture Diagrams",
        "Cost Optimization",
        "Cloud Governance"
    ]
}

def get_connection():
    connection = sqlite3.connect(DATABASE)

    # Enable foreign-key checking
    connection.execute("PRAGMA foreign_keys = ON")

    return connection

def ensure_auth_columns():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "PRAGMA table_info(students)"
    )

    columns = {
        row[1]
        for row in cursor.fetchall()
    }

    if "password_salt" not in columns:

        cursor.execute("""
            ALTER TABLE students
            ADD COLUMN password_salt TEXT
        """)

    if "password_hash" not in columns:

        cursor.execute("""
            ALTER TABLE students
            ADD COLUMN password_hash TEXT
        """)

    connection.commit()
    connection.close()


def create_password_hash(password):

    salt = secrets.token_bytes(16)

    password_hash = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1
    )

    return (
        base64.b64encode(salt).decode("utf-8"),
        base64.b64encode(password_hash).decode("utf-8")
    )


def verify_password(
    password,
    stored_salt,
    stored_hash
):

    salt = base64.b64decode(
        stored_salt
    )

    expected_hash = base64.b64decode(
        stored_hash
    )

    actual_hash = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1
    )

    return hmac.compare_digest(
        actual_hash,
        expected_hash
    )


# =========================================================
# DATABASE TABLES
# =========================================================
def create_tables():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS topics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            topic_name TEXT NOT NULL UNIQUE
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS subtopics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            topic_id INTEGER NOT NULL,
            subtopic_name TEXT NOT NULL,

            UNIQUE(topic_id, subtopic_name),

            FOREIGN KEY(topic_id)
                REFERENCES topics(id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_name TEXT NOT NULL UNIQUE
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS student_progress (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            student_id INTEGER NOT NULL,
            subtopic_id INTEGER NOT NULL,

            learned INTEGER DEFAULT 0,
            concept_clear INTEGER DEFAULT 0,
            hands_on INTEGER DEFAULT 0,
            interview_ready INTEGER DEFAULT 0,
            need_help INTEGER DEFAULT 0,

            UNIQUE(student_id, subtopic_id),

            FOREIGN KEY(student_id)
                REFERENCES students(id),

            FOREIGN KEY(subtopic_id)
                REFERENCES subtopics(id)
        )
    """)

    connection.commit()
    connection.close()


# =========================================================
# INSERT TOPICS AND SUBTOPICS
# =========================================================
def seed_topics():
    connection = get_connection()
    cursor = connection.cursor()

    for topic_name, subtopics in TOPICS.items():

        cursor.execute("""
            INSERT OR IGNORE INTO topics (
                topic_name
            )
            VALUES (?)
        """, (
            topic_name,
        ))

        cursor.execute("""
            SELECT id
            FROM topics
            WHERE topic_name = ?
        """, (
            topic_name,
        ))

        topic_id = cursor.fetchone()[0]

        for subtopic_name in subtopics:

            cursor.execute("""
                INSERT OR IGNORE INTO subtopics (
                    topic_id,
                    subtopic_name
                )
                VALUES (?, ?)
            """, (
                topic_id,
                subtopic_name
            ))

    connection.commit()
    connection.close()


# =========================================================
# FASTAPI APPLICATION
# =========================================================
app = FastAPI()

SESSION_SECRET = os.getenv(
    "SESSION_SECRET",
    "dev-only-secret-change-this-before-production"
)

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    same_site="lax",
    https_only=False
)


templates = Jinja2Templates(
    directory="templates"
)


app.mount(
    "/static",
    StaticFiles(directory="static"),
    name="static"
)


create_tables()
ensure_auth_columns()
seed_topics()


# =========================================================
# HOME PAGE + DASHBOARD
# =========================================================
@app.get("/")
def home(request: Request):

    student_id = request.session.get("student_id")
    student_name = request.session.get("student_name")

    # Not logged in: show the dedicated login/register page.
    if not student_id:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={}
        )

    connection = get_connection()
    cursor = connection.cursor()

    # -----------------------------------------------------
    # Get all main topics
    # -----------------------------------------------------
    cursor.execute("""
        SELECT
            id,
            topic_name
        FROM topics
        ORDER BY topic_name
    """)

    topics = cursor.fetchall()

    # -----------------------------------------------------
    # Default dashboard values
    # -----------------------------------------------------
    overall_progress = 0
    hands_on_progress = 0
    interview_readiness = 0
    need_help_count = 0

    topics_started = 0
    topics_completed = 0
    total_topics = len(topics)

    topic_progress = []

    # -----------------------------------------------------
    # Verify authenticated student
    # -----------------------------------------------------
    if student_id:

        cursor.execute("""
            SELECT
                id,
                student_name
            FROM students
            WHERE id = ?
        """, (
            student_id,
        ))

        student = cursor.fetchone()

        if student:

            # Always trust the DB value rather than browser input
            student_id = student[0]
            student_name = student[1]

            request.session["student_name"] = student_name

            # -------------------------------------------------
            # Count all subtopics
            # -------------------------------------------------
            cursor.execute("""
                SELECT COUNT(*)
                FROM subtopics
            """)

            total_subtopics = cursor.fetchone()[0]

            # -------------------------------------------------
            # Get student's total checkbox values
            # -------------------------------------------------
            cursor.execute("""
                SELECT
                    COALESCE(SUM(learned), 0),
                    COALESCE(SUM(concept_clear), 0),
                    COALESCE(SUM(hands_on), 0),
                    COALESCE(SUM(interview_ready), 0),
                    COALESCE(SUM(need_help), 0)

                FROM student_progress

                WHERE student_id = ?
            """, (
                student_id,
            ))

            totals = cursor.fetchone()

            learned_total = totals[0]
            concept_total = totals[1]
            hands_on_total = totals[2]
            interview_total = totals[3]
            need_help_count = totals[4]

            # -------------------------------------------------
            # Calculate overall dashboard percentages
            # -------------------------------------------------
            if total_subtopics > 0:

                completed_checkpoints = (
                    learned_total
                    + concept_total
                    + hands_on_total
                    + interview_total
                )

                possible_checkpoints = (
                    total_subtopics * 4
                )

                overall_progress = round(
                    completed_checkpoints
                    / possible_checkpoints
                    * 100,
                    1
                )

                hands_on_progress = round(
                    hands_on_total
                    / total_subtopics
                    * 100,
                    1
                )

                interview_readiness = round(
                    interview_total
                    / total_subtopics
                    * 100,
                    1
                )

            # -------------------------------------------------
            # Calculate topic-wise progress
            # -------------------------------------------------
            cursor.execute("""
                SELECT
                    t.id,
                    t.topic_name,

                    COUNT(s.id)
                        AS subtopic_count,

                    COALESCE(
                        SUM(sp.learned),
                        0
                    ),

                    COALESCE(
                        SUM(sp.concept_clear),
                        0
                    ),

                    COALESCE(
                        SUM(sp.hands_on),
                        0
                    ),

                    COALESCE(
                        SUM(sp.interview_ready),
                        0
                    )

                FROM topics t

                LEFT JOIN subtopics s
                    ON s.topic_id = t.id

                LEFT JOIN student_progress sp
                    ON sp.subtopic_id = s.id
                    AND sp.student_id = ?

                GROUP BY
                    t.id,
                    t.topic_name

                ORDER BY
                    t.topic_name
            """, (
                student_id,
            ))

            for row in cursor.fetchall():

                topic_id = row[0]
                topic_name = row[1]
                subtopic_count = row[2]

                learned = row[3]
                concept_clear = row[4]
                hands_on = row[5]
                interview_ready = row[6]

                if subtopic_count > 0:

                    completed = (
                        learned
                        + concept_clear
                        + hands_on
                        + interview_ready
                    )

                    possible = (
                        subtopic_count * 4
                    )

                    percentage = round(
                        completed
                        / possible
                        * 100,
                        1
                    )

                else:
                    percentage = 0

                if percentage > 0:
                    topics_started += 1

                if percentage == 100:
                    topics_completed += 1

                topic_progress.append({
                    "id": topic_id,
                    "name": topic_name,
                    "progress": percentage
                })

        else:
            # Session contains an invalid/deleted user
            connection.close()
            request.session.clear()

            return RedirectResponse(
                url="/",
                status_code=303
            )

    connection.close()

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "topics": topics,
            "student_name": student_name,
            "overall_progress": overall_progress,
            "hands_on_progress": hands_on_progress,
            "interview_readiness": interview_readiness,
            "need_help_count": need_help_count,
            "topics_started": topics_started,
            "topics_completed": topics_completed,
            "total_topics": total_topics,
            "topic_progress": topic_progress
        }
    )


# =========================================================
# REGISTER STUDENT
# =========================================================
@app.post("/register")
async def register_student(request: Request):

    form = await request.form()

    student_name = (
        form.get("student_name", "")
        .strip()
    )

    password = form.get(
        "password",
        ""
    )

    confirm_password = form.get(
        "confirm_password",
        ""
    )

    if not student_name:
        return RedirectResponse(
            url="/?register=missing_name",
            status_code=303
        )

    if len(password) < 8:
        return RedirectResponse(
            url="/?register=weak_password",
            status_code=303
        )

    if password != confirm_password:
        return RedirectResponse(
            url="/?register=password_mismatch",
            status_code=303
        )

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            student_name,
            password_hash
        FROM students
        WHERE lower(student_name) = lower(?)
    """, (
        student_name,
    ))

    student = cursor.fetchone()

    # Existing student created by the old version of this app:
    # attach a password to the SAME record so old progress is preserved.
    if student and not student[2]:

        student_id = student[0]
        canonical_name = student[1]

        salt, password_hash = create_password_hash(
            password
        )

        cursor.execute("""
            UPDATE students
            SET
                password_salt = ?,
                password_hash = ?
            WHERE id = ?
        """, (
            salt,
            password_hash,
            student_id
        ))

    elif student:

        connection.close()

        return RedirectResponse(
            url="/?register=exists",
            status_code=303
        )

    else:

        salt, password_hash = create_password_hash(
            password
        )

        cursor.execute("""
            INSERT INTO students (
                student_name,
                password_salt,
                password_hash
            )
            VALUES (?, ?, ?)
        """, (
            student_name,
            salt,
            password_hash
        ))

        student_id = cursor.lastrowid
        canonical_name = student_name

    connection.commit()
    connection.close()

    request.session.clear()

    request.session["student_id"] = student_id
    request.session["student_name"] = canonical_name

    return RedirectResponse(
        url="/",
        status_code=303
    )


# =========================================================
# LOGIN STUDENT
# =========================================================
@app.post("/login")
async def login_student(request: Request):

    form = await request.form()

    student_name = (
        form.get("student_name", "")
        .strip()
    )

    password = form.get(
        "password",
        ""
    )

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            student_name,
            password_salt,
            password_hash
        FROM students
        WHERE lower(student_name) = lower(?)
    """, (
        student_name,
    ))

    student = cursor.fetchone()

    connection.close()

    if not student:
        return RedirectResponse(
            url="/?login=failed",
            status_code=303
        )

    if not student[2] or not student[3]:
        return RedirectResponse(
            url="/?login=setup_required",
            status_code=303
        )

    try:
        password_ok = verify_password(
            password,
            student[2],
            student[3]
        )
    except (ValueError, TypeError):
        password_ok = False

    if not password_ok:
        return RedirectResponse(
            url="/?login=failed",
            status_code=303
        )

    request.session.clear()

    request.session["student_id"] = student[0]
    request.session["student_name"] = student[1]

    return RedirectResponse(
        url="/",
        status_code=303
    )


# =========================================================
# LOGOUT
# =========================================================
@app.post("/logout")
def logout_student(request: Request):

    request.session.clear()

    response = RedirectResponse(
        url="/",
        status_code=303
    )

    # Clean up the old cookie from the previous app version.
    response.delete_cookie("student_name")

    return response


# =========================================================
# OLD ROUTES - SAFE REDIRECTS
# =========================================================
@app.post("/select-student")
def old_select_student():

    return RedirectResponse(
        url="/",
        status_code=303
    )


@app.post("/change-student")
def old_change_student(request: Request):

    request.session.clear()

    response = RedirectResponse(
        url="/",
        status_code=303
    )

    response.delete_cookie("student_name")

    return response


# =========================================================
# TOPIC PAGE
# =========================================================
@app.get("/topic/{topic_id}")
def topic_page(
    request: Request,
    topic_id: int
):

    student_id = request.session.get(
        "student_id"
    )

    if not student_id:

        return RedirectResponse(
            url="/",
            status_code=303
        )

    connection = get_connection()
    cursor = connection.cursor()

    # -----------------------------------------------------
    # Verify current authenticated student
    # -----------------------------------------------------
    cursor.execute("""
        SELECT
            id,
            student_name
        FROM students
        WHERE id = ?
    """, (
        student_id,
    ))

    student = cursor.fetchone()

    if not student:

        connection.close()
        request.session.clear()

        return RedirectResponse(
            url="/",
            status_code=303
        )

    student_id = student[0]
    student_name = student[1]

    # -----------------------------------------------------
    # Find topic
    # -----------------------------------------------------
    cursor.execute("""
        SELECT topic_name
        FROM topics
        WHERE id = ?
    """, (
        topic_id,
    ))

    topic = cursor.fetchone()

    if not topic:

        connection.close()

        return RedirectResponse(
            url="/",
            status_code=303
        )

    # -----------------------------------------------------
    # Get subtopics
    # -----------------------------------------------------
    cursor.execute("""
        SELECT
            id,
            subtopic_name
        FROM subtopics
        WHERE topic_id = ?
        ORDER BY id
    """, (
        topic_id,
    ))

    subtopics = cursor.fetchall()

    progress_data = {}

    # -----------------------------------------------------
    # Load ONLY this authenticated student's progress
    # -----------------------------------------------------
    cursor.execute("""
        SELECT
            sp.subtopic_id,
            sp.learned,
            sp.concept_clear,
            sp.hands_on,
            sp.interview_ready,
            sp.need_help

        FROM student_progress sp

        JOIN subtopics s
            ON s.id = sp.subtopic_id

        WHERE
            sp.student_id = ?
            AND s.topic_id = ?
    """, (
        student_id,
        topic_id
    ))

    for row in cursor.fetchall():

        progress_data[row[0]] = {
            "learned": row[1],
            "concept_clear": row[2],
            "hands_on": row[3],
            "interview_ready": row[4],
            "need_help": row[5]
        }

    connection.close()

    return templates.TemplateResponse(
        request=request,
        name="topic.html",
        context={
            "topic_id": topic_id,
            "topic": topic,
            "subtopics": subtopics,
            "student_name": student_name,
            "progress_data": progress_data
        }
    )


# =========================================================
# SAVE TOPIC PROGRESS
# =========================================================
@app.post("/topic/{topic_id}/save")
async def save_topic_progress(
    request: Request,
    topic_id: int
):

    student_id = request.session.get(
        "student_id"
    )

    if not student_id:

        return RedirectResponse(
            url="/",
            status_code=303
        )

    form = await request.form()

    connection = get_connection()
    cursor = connection.cursor()

    # -----------------------------------------------------
    # Verify authenticated student.
    # We DO NOT accept student_id/student_name from the form.
    # -----------------------------------------------------
    cursor.execute("""
        SELECT id
        FROM students
        WHERE id = ?
    """, (
        student_id,
    ))

    student = cursor.fetchone()

    if not student:

        connection.close()
        request.session.clear()

        return RedirectResponse(
            url="/",
            status_code=303
        )

    student_id = student[0]

    # -----------------------------------------------------
    # Verify topic exists
    # -----------------------------------------------------
    cursor.execute("""
        SELECT id
        FROM topics
        WHERE id = ?
    """, (
        topic_id,
    ))

    if not cursor.fetchone():

        connection.close()

        return RedirectResponse(
            url="/",
            status_code=303
        )

    # -----------------------------------------------------
    # Get subtopics only for selected main topic
    # -----------------------------------------------------
    cursor.execute("""
        SELECT id
        FROM subtopics
        WHERE topic_id = ?
    """, (
        topic_id,
    ))

    subtopic_ids = [
        row[0]
        for row in cursor.fetchall()
    ]

    # -----------------------------------------------------
    # Insert or update each subtopic for ONLY the
    # authenticated student
    # -----------------------------------------------------
    for subtopic_id in subtopic_ids:

        learned = (
            f"learned_{subtopic_id}"
            in form
        )

        concept_clear = (
            f"concept_clear_{subtopic_id}"
            in form
        )

        hands_on = (
            f"hands_on_{subtopic_id}"
            in form
        )

        interview_ready = (
            f"interview_ready_{subtopic_id}"
            in form
        )

        need_help = (
            f"need_help_{subtopic_id}"
            in form
        )

        cursor.execute("""
            INSERT INTO student_progress (
                student_id,
                subtopic_id,
                learned,
                concept_clear,
                hands_on,
                interview_ready,
                need_help
            )

            VALUES (?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT(
                student_id,
                subtopic_id
            )

            DO UPDATE SET
                learned =
                    excluded.learned,

                concept_clear =
                    excluded.concept_clear,

                hands_on =
                    excluded.hands_on,

                interview_ready =
                    excluded.interview_ready,

                need_help =
                    excluded.need_help
        """, (
            student_id,
            subtopic_id,
            learned,
            concept_clear,
            hands_on,
            interview_ready,
            need_help
        ))

    connection.commit()
    connection.close()

    return RedirectResponse(
        url=f"/topic/{topic_id}",
        status_code=303
    )
