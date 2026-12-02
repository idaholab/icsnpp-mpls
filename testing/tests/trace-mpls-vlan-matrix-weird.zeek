# @TEST-DOC: The third VLAN tag in mpls_vlan_matrix.pcap overwrites inner_vlan, which Zeek 8.2 and later report as triple_tagged_vlan_unsupported. Older versions overwrite it without a weird, so this test only runs on 8.2+.
# @TEST-REQUIRES: zeek -e 'exit(Version::at_least("8.2") ? 0 : 1);'
# @TEST-EXEC: bash $SCRIPTS/run-mpls-trace $TRACES/mpls_vlan_matrix.pcap
# @TEST-EXEC: btest-diff weird.out
