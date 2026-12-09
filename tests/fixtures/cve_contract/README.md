# Shared CVE feed contract fixtures

These synthetic IDs, app references and repository names describe only the publication
shape. They do not describe actual defects. The inline and split fixtures cover empty
archives, a removed app, history across two parts, duplicate historical copies, and a
current open row with an archived copy. The split manifest lists four raw archives. A
reader keeps two archived rows and one open row: for CVE-2026-0001 the later archive
(`fixed_in_latest`) wins, and CVE-2026-0003 remains open.

The real-volume comparison is the public publisher snapshot at commit
`758b2918a707cea5d1bf798a06fc4b741916700f` and the last inline snapshot at
`e0595c3c8662`. Neither production snapshot is vendored in this test directory.
