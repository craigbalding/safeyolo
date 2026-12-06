import os
import pathlib
import select
import signal
import socket
import subprocess
import sys
import tempfile
import json

cli=sys.argv[1]
for action, expected in [('exit 137',(137,None)),('kill -KILL $$',(None,9)),('exec sleep 30',None)]:
    with tempfile.TemporaryDirectory() as d:
        path=pathlib.Path(d)/'gofer-exit.json'
        with open(cli,'rb') as exe, path.open('wb') as exit_report:
            host, child=socket.socketpair()
            script='echo $$; '+action
            args=[cli,'--wait-share-gofer',str(exe.fileno()),str(child.fileno()),str(exit_report.fileno()),'-c',script]
            with subprocess.Popen(args,pass_fds=(exe.fileno(),child.fileno(),exit_report.fileno()),stdout=subprocess.PIPE,text=True) as p:
                child.close()
                gofer=int(p.stdout.readline())
                host.sendall(json.dumps(dict(gofer_pid=gofer,launcher_pid=p.pid)).encode())
                host.close()
                if expected is None:
                    pidfd=os.pidfd_open(gofer)
                    os.kill(p.pid,signal.SIGTERM)
                    poller=select.poll(); poller.register(pidfd,select.POLLIN)
                    assert poller.poll(5000)
                    os.close(pidfd)
                    assert p.wait(5)==-signal.SIGTERM
                    print('parent-death signal stopped the child')
                else:
                    assert p.wait(5)==0
                    result=json.loads(path.read_text())
                    assert (result['exit_code'],result['signal'])==expected
                    print(action,result['exit_code'],result['signal'])
