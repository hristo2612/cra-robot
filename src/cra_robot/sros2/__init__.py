"""Read-only static audit of an SROS2 deployment.

Reads a project folder (``keystore/`` plus optional ``runtime.env``,
``docker-compose.yml`` and ``launch/*.launch.xml``) and reports findings from
the DDS Security 1.1, sros2 and rcl rules. Nothing is executed on the robot,
nothing is written inside the audited folder, and no network call is made.

Modules:

    codes      the finding codes and their one-line meanings
    openssl    X.509 and S/MIME reads through the system ``openssl`` binary
    documents  content rules for permissions and governance documents
    miniyaml   the YAML subset a compose file needs (standard library only)
    runtime    runtime contexts (env file, compose services, launch files)
    audit      one case folder in, a list of findings out
    command    the ``cra-robot audit-sros2`` subcommand
"""

from .audit import audit_case, audit_suite  # noqa: F401
from .codes import CODES  # noqa: F401
