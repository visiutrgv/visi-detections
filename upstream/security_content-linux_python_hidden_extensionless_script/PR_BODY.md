### Details

New detection: **Linux Python Hidden Extensionless Script** (`detections/endpoint/linux_python_hidden_extensionless_script.yml`), Anomaly, T1059.006, Sysmon for Linux EventID 1 on `Endpoint.Processes`, stories Compromised Linux Host.

The following analytic detects a Python interpreter started with a single hidden, extensionless script in a home directory as its only argument, for example "python3 /home/<user>/.sysinfo" or "/home/<user>/.pyp/python /home/<user>/.n2/pay". This is how the BeaverTail loader starts the InvisibleFerret Python backdoor in the DPRK "Contagious Interview" campaign, which targets developers and students with fake job-interview coding tasks and npm packages. The loader saves the next stage as a hidden file in the home directory, keeps its modules in a hidden folder such as .n2 and may run them with a bundled interpreter under a hidden .pyp folder. The search uses Sysmon for Linux process creation data mapped to the Endpoint data model and matches the interpreter (python, python2, python3, python3.N, or anything under /.pyp/), then a command line made of the interpreter, optional single-dash flags and one script path of the form /home/<user>/.<name> or /root/.<name>, or one level deeper inside such a hidden folder, with no extension. Python tool folders (.pyenv, .local, .venv, .virtualenvs, .cache, .vscode-server, .cursor-server, .nvm, .conda) and "-m" or "-c" runs are excluded. Raise the priority when the parent process is node, or a shell whose parent is node, or when the interpreter is under /.pyp/.

Overlap with existing content: Nothing in security_content detects this. The highest score is 0.28 (`Linux Suspicious React or Next.js Child Process`, which shares only `python`). `Linux Auditd Hidden Files And Directories Creation` is a broad neighbor (any hidden file created with auditd), not a duplicate.

Testing:

- Test data: `datasets/attack_techniques/T1059.006/linux_python_hidden_extensionless_script/sysmon_linux.log` from splunk/attack_data PR <link to the attack_data PR>. It was recorded on a disposable Debian 13 VM with Sysmon for Linux and auditd, and the VM had no internet access. No real malware was run: binaries are copies of `/bin/true` or `/bin/sleep`, or short harmless scripts, and network addresses are RFC 5737 or `.invalid`.
- True positives: 5 runs (system python3 running `~/.sysinfo` as a normal user, `python3 -u` running `~/.n2/pay`, a bundled interpreter under `~/.pyp` running `~/.sysinfo`, a node parent spawning python3 directly and through `sh -c`, and root running a hidden extensionless script in /root). The Sigma version of this rule matches 6 events in this recording.
- Benign runs recorded on the same VM: 6 benign runs (`.py` scripts in and out of hidden folders, venv creation and `-m` runs, extensionless helpers in `.cache` and `.local`, a Python tool reading a hidden file as its argument, hidden files run by bash and sh, and a node-gyp style build helper). The Sigma version matches none of them.
- `contentctl-ng build` and `contentctl-ng test plan` pass with this file added to `develop` `7cb440e3c6a5`. `scripts/enforce_yaml_field_order.py` and `yamllint` pass.

Example command lines from the recording:

```
python3 /home/victim/.sysinfo
python3 -u /home/victim/.n2/pay
/home/victim/.pyp/python /home/victim/.sysinfo
sh -c python3 /home/victim/.sysinfo
/usr/bin/python3.13 -B /root/.sysupd
```

### Checklist

- [ ] Validate name matches `<platform>_<mitre att&ck technique>_<short description>` nomenclature (named `linux_<short description>` like current Linux detections; no technique ID in the name)
- [ ] [CI/CD](https://github.com/splunk/security_content/actions) jobs passed ✔️
- [ ] Validated SPL logic. (Builds and plans; the logic matches the Sigma rule, which is tested on this data. Not yet run on a live Splunk.)
- [x] Validated tags, description, and how to implement.
- [x] Verified references match analytic.
- [x] Confirm updates to lookups are handled properly.

### Notes For Submitters and Reviewers

- If you're submitting a PR from a fork, ensuring the box to allow updates from maintainers is checked will help speed up the process of getting it merged.
- Checking the output of the `build` CI job when it fails will likely show an error about what is failing. You may have a very descriptive error of the specific field(s) in the specific file(s) that is causing an issue. In some cases, its also possible there is an issue with the YAML. Many of these can be caught with the pre-commit hooks if you set them up. These errors will be less descriptive as to what exactly is wrong, but will give you a column and row position in a specific file where the YAML processing breaks. If you're having trouble with this, feel free to add a comment to your PR tagging one of the maintainers and we'll be happy to help troubleshoot it.
- Updates to existing lookup files can be tricky, because of how Splunk handles application updates and the differences between existing lookup files being updated vs new lookups. You can read more [here](https://help.splunk.com/en/splunk-cloud-platform/administer/admin-manual/9.3.2411/manage-apps-and-add-ons-in-splunk-cloud-platform/manage-private-apps-on-your-splunk-cloud-platform-deployment#ariaid-title7) but the short version is that any changes to lookup files need to bump the the date and version in the associated YAML file.
