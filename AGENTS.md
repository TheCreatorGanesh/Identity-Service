# Repository Agent Instructions

## Development Workflow
- Before making any file changes, follow the global `git-branch-prep` skill (`~/.gemini/antigravity/skills/git-branch-prep/SKILL.md`): if the current branch (excluding `main`) is already merged into `origin/main`, delete it and create a new branch from `origin/main` before proceeding.
- Ensure all automated tests and formatting checks pass before committing.
- Keep CI/CD workflows configuration-driven via GitHub Repository Variables (`${{ vars.* }}`); see [`.github/README.md`](.github/README.md).
