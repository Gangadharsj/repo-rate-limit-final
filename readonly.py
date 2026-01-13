import requests
import sys
import os
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

GITHUB_API = "https://api.github.com"
TOKEN = os.getenv("GITHUB_TOKEN")
HEADERS = {
    "Authorization": f"token {TOKEN}",
    "Accept": "application/vnd.github+json",
}

# -------------------------------
# Get all branches
# -------------------------------
def get_branches(owner, repo):
    r = requests.get(
        f"{GITHUB_API}/repos/{owner}/{repo}/branches",
        headers=HEADERS,
        verify=False
    )
    r.raise_for_status()
    return [b["name"] for b in r.json()]

# -------------------------------
# Protect a branch
# -------------------------------
def protect_branch(owner, repo, branch):
    payload = {
        "required_status_checks": None,
        "enforce_admins": True,
        "required_pull_request_reviews": None,
        "restrictions": None,
        "allow_force_pushes": False,
        "allow_deletions": False,
    }

    r = requests.put(
        f"{GITHUB_API}/repos/{owner}/{repo}/branches/{branch}/protection",
        headers=HEADERS,
        json=payload,
        verify=False
    )

    if r.status_code == 404:
        print(f" Branch not found or no admin access: {branch}")
        return

    r.raise_for_status()
    print(f" Protected branch: {branch}")

# -------------------------------
# Get all collaborators
# -------------------------------
def get_collaborators(owner, repo):
    r = requests.get(
        f"{GITHUB_API}/repos/{owner}/{repo}/collaborators",
        headers=HEADERS,
        verify=False
    )
    r.raise_for_status()
    return [c["login"] for c in r.json()]

# -------------------------------
# Downgrade collaborator to READ
# -------------------------------
def make_collaborator_readonly(owner, repo, username):
    if username.lower() == owner.lower():
        print(f" Skipping owner: {username}")
        return

    payload = {
        "permission": "pull"   # pull = read-only
    }

    r = requests.put(
        f"{GITHUB_API}/repos/{owner}/{repo}/collaborators/{username}",
        headers=HEADERS,
        json=payload,
        verify=False
    )

    if r.status_code == 422:
        print(f" Cannot change permission for: {username}")
        return

    if r.status_code in [403, 404]:
        print(f" No permission or user not found: {username}")
        return

    r.raise_for_status()
    print(f" Set READ access for collaborator: {username}")

# -------------------------------
# Create Ruleset (applies to ALL branches incl. future)
# -------------------------------
def create_readonly_ruleset(owner, repo, admin_user):
    url = f"{GITHUB_API}/repos/{owner}/{repo}/rulesets"

    payload = {
        "name": "Global Read-Only for Collaborators",
        "target": "branch",
        "enforcement": "active",

        # Apply to ALL branches
        "conditions": {
            "ref_name": {
                "include": ["*"],
                "exclude": []
            }
        },

        "rules": [
            # Block force pushes
            {"type": "non_fast_forward"},
            # Block deletions
            {"type": "deletion"},
            # Require PRs (no direct push)
            {
                "type": "pull_request",
                "parameters": {
                    "required_approving_review_count": 0
                }
            },
            # Restrict who can push
            {
                "type": "update",
                "parameters": {
                    "restricts_pushes": True,
                    "allowed_users": [admin_user],  # Only you can push
                    "allowed_teams": [],
                    "allowed_apps": []
                }
            }
        ]
    }

    r = requests.post(url, headers=HEADERS, json=payload, verify=False)

    if r.status_code in [200, 201]:
        print(" Ruleset created: All branches are now READ-ONLY for collaborators")
    elif r.status_code == 422:
        print("⚠ Ruleset already exists or invalid configuration")
    else:
        print(" Failed to create ruleset")
        print(r.status_code, r.text)
        sys.exit(1)

# -------------------------------
# Main logic
# -------------------------------
def make_repo_fully_readonly(owner, repo):
    print(" Fetching branches...")
    branches = get_branches(owner, repo)
    print(f"Found branches: {branches}")

    for branch in branches:
        protect_branch(owner, repo, branch)

    print("\n Fetching collaborators...")
    collaborators = get_collaborators(owner, repo)
    print(f"Found collaborators: {collaborators}")

    for user in collaborators:
        make_collaborator_readonly(owner, repo, user)

    print("\n Applying GLOBAL ruleset...")
    create_readonly_ruleset(owner, repo, owner)

    print(f"\n Repository '{owner}/{repo}' is now FULLY READ-ONLY for all collaborators")

# -------------------------------
# Entry point
# -------------------------------
if __name__ == "__main__":
    if not TOKEN:
        print(" Set GITHUB_TOKEN environment variable")
        sys.exit(1)

    if len(sys.argv) != 3:
        print("Usage: python final.py <owner> <repo>")
        sys.exit(1)

    owner = sys.argv[1]
    repo = sys.argv[2]

    make_repo_fully_readonly(owner, repo)
