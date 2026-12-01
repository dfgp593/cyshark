## Contributing to Cyshark

Thank you for your interest in contributing to Cyshark!
We welcome contributions from the community, whether it's fixing bugs, adding new features, improving documentation, or suggesting enhancements.

### How to Contribute

#### 1. Report Bugs or Request Features

- Open an [Issue](https://github.com/dfgp593/cyshark/issues).
- Describe the problem clearly.
- Include steps to reproduce, if applicable.

#### 2. Fork the Repository

- Create your own fork of the repository.
- Clone the fork to your local system.

```bash
git clone https://github.com/<your_username>/cyshark.git
```

#### 3. Create a Branch

- Create a feature or fix branch using a descriptive name.

```bash
git checkout -b feature/add-new-detector
```

#### 4. Make Changes

- Follow the existing code style.
- Write clean, maintainable, and documented code.
- Add unit or integration tests if applicable.

#### 5. Run Tests and Linters

- Run the [local checks in the README](README.md#local-checks) before opening a PR.

#### 6. Commit and Push

- Commit your changes with a meaningful message.

```bash
git commit -m "Add new TCP reset count metric"
```

- Push the changes to your fork.

```bash
git push origin feature/add-new-detector
```

#### 7. Submit a Pull Request

- Go to the original repository.
- Click on **"Compare & pull request"**.
- Provide a clear title and description.
- Reference related issues if any.

### Code Style Guidelines

- Follow [PEP 8](https://peps.python.org/pep-0008/) for Python code.
- Use consistent naming and formatting.
- Keep functions small and focused.

### Contributing to CI

- For changes to the CI workflow, explain which checks, triggers, or permissions
  change and why.
- Include the checks you ran locally and any relevant GitHub Actions run in
  the pull request.
- Update the README when a change affects local commands or CI behavior.

### Feature Suggestions

Want to propose a new idea? Open a [Discussion](https://github.com/dfgp593/cyshark/discussions) and let's talk about it!

### Contact

For questions or help, please open an Issue or reach out to the maintainer via GitHub.

Thanks again for contributing to Cyshark!
