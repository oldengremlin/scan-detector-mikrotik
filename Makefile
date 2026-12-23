GEN = bin/gen-scandet

all: dist/scandet-ipv4.rsc dist/scandet-ipv6.rsc \
     dist/scandet-uninstall-ipv4.rsc dist/scandet-uninstall-ipv6.rsc

dist/scandet-ipv%.rsc: $(GEN) conf/scandet.conf
	$(GEN) --family $* > $@.tmp && mv $@.tmp $@

dist/scandet-uninstall-ipv%.rsc: $(GEN) conf/scandet.conf
	$(GEN) --uninstall --family $* > $@.tmp && mv $@.tmp $@

test: all
	prove t

.PHONY: all test
