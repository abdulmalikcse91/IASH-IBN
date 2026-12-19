# Upload to GitHub (Ubuntu, private repository first)

Extract the ZIP into Downloads. This creates IASH-IBN-Final-Project. Keep your original research directory as an independent backup.

    cd ~/Downloads/IASH-IBN-Final-Project
    sha256sum -c SHA256SUMS.txt
    sudo apt update
    sudo apt install git gh -y
    gh auth login
    gh auth setup-git
    gh auth status

Choose GitHub.com, HTTPS, and sign in through the browser. Never share an access token or password. Configure your own Git identity if needed using git config --global user.name and git config --global user.email.

    git init -b main
    git add -n .
    git status --short

Review the full file list, including recorded logs, models and dataset terms. The package contains no manuscript or reviewer response. No license has been selected. Do not upload any credentials. Keep it private until all authors approve.

    git add .
    git diff --cached --stat
    git commit -m "Archive IASH-IBN implementation and revision evidence"
    gh repo create IASH-IBN --private --source=. --remote=origin
    git remote -v
    git push -u origin main
    gh repo view --web

If IASH-IBN is already used in your GitHub account, choose an unused repository name or explicitly confirm the correct existing target. Do not force-push or overwrite an existing history. Review missing artifacts and rights before making a public repository or claiming full reproducibility.
