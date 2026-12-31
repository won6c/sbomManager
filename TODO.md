# TODO

Planned work. Nothing on this page is implemented yet.

## Connection inventory: which servers does this artifact point to?

Companies are attacked through assets they did not know they had. An SBOM says what a product is made of, but not which servers it
depends on. This step would list the servers, databases and cloud storage that an image or firmware refers to, using static analysis only.

**Step 1: configuration and image metadata**

- [ ] Read URLs, domains, IP addresses and database addresses from configuration files and environment variables
- [ ] Read the ports an image declares (`EXPOSE`)
- [ ] Remove passwords and tokens from addresses before they are stored
- [ ] Record the file each address came from, and whether it was a setting or only a string
- [ ] Write the results as CycloneDX `services`, next to the components

**Step 2: dashboard**

- [ ] Search by server: which artifacts point to this address?
- [ ] Show addresses that were not in the previous scan

**Step 3: strings in binaries**

- [ ] Fix the rules and the pass limit first, then measure false positives (documentation links, examples, XML namespaces) on unused files
- [ ] Add this source only if it meets the limit

**Limits known in advance**

- An address in a file does not prove that the program connects to it. Results are candidates.
- Addresses built at run time, or supplied from outside the artifact, are not found.
- A server that no scanned artifact mentions stays unknown. This does not replace network or cloud asset discovery, and it will not scan networks.
