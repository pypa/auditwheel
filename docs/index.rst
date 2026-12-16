Inspect and repair a Linux wheel
================================

Suppose you have built a wheel on x86-64 Linux and want to distribute it to
users with glibc 2.17 or later. A filename ending in ``linux_x86_64.whl``
identifies the operating system and architecture, but says nothing about the
oldest glibc the compiled code needs. Use ``auditwheel show`` to inspect the
binary before choosing a target.

Inspect the input
-----------------

On an x86-64 Linux machine with auditwheel and patchelf installed, you can try
the following with the small binary wheel in an auditwheel source checkout.
For your own project, set ``wheel`` to the wheel produced by your build::

    wheel=tests/bundled-wheels/glibc/testsimple-0.0.1-cp313-cp313-linux_x86_64.whl
    auditwheel show "$wheel"

For this example, ``show`` reports that the wheel already satisfies
``manylinux_2_5_x86_64`` and requires no external shared libraries. It
doesn't rename the input. For a wheel that does depend on external shared
libraries, run ``auditwheel -v show "$wheel"`` to see the libraries that
would need to be bundled to meet a particular policy.

Repair for a target
-------------------

Choose the oldest glibc version you intend to support and write the result
to a separate directory::

    auditwheel repair --plat manylinux_2_17_x86_64 -w wheelhouse "$wheel"

``repair`` copies any required non-policy libraries it can find into the wheel
and adjusts the library search paths. For the example wheel, there is nothing
to copy: the result differs in its tags. If your wheel uses a glibc symbol
newer than the requested target, repair cannot make the symbol available on
older systems. Rebuild the extension and its dependencies in a suitable
`manylinux build image <https://github.com/pypa/manylinux#readme>`_, then
inspect the new wheel.

Read the output filename
------------------------

For the example above, auditwheel writes **one wheel** with four platform
tags separated by dots. They represent two glibc baselines:

* ``manylinux_2_17_x86_64`` is the requested tag. ``manylinux2014_x86_64``
  is its legacy alias.
* ``manylinux_2_5_x86_64`` is the older baseline the example qualifies for.
  ``manylinux1_x86_64`` is its legacy alias.

An installer needs to match **any one** of the platform tags, along with the
wheel's Python and ABI tags (both ``cp313`` here). There is no need to split
the filename or upload the same wheel under several names. If you only want
to advertise the requested baseline, pass ``--only-plat`` to ``repair``; its
legacy alias is still included.

See `PEP 600 <https://peps.python.org/pep-0600/#legacy-manylinux-tags>`_
for the manylinux aliases and `PEP 425
<https://peps.python.org/pep-0425/#compressed-tag-sets>`_ for compressed
tag sets.
