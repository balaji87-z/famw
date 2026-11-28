public_suffix_list.dat is the Public Suffix List, maintained by Mozilla and
the community at https://publicsuffix.org. It is the list browsers use to
tell where a registry's part of a domain name ends ("co.uk") and the part
someone registered begins.

The file is included unchanged. It is licensed under the Mozilla Public
License 2.0, as the notice at the top of the file says; a copy of the licence
is at https://mozilla.org/MPL/2.0/. That licence covers this one file only.

The VERSION line near the top of the file gives the date it was built.
To fetch a newer copy: python3 scripts/update_public_suffix_list.py
