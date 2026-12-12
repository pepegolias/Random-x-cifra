import queue, runpy, tempfile, threading
from pathlib import Path
m=runpy.run_path(str(Path(__file__).resolve().parents[2]/'tools'/'randomx-cifra-gui'))
with tempfile.TemporaryDirectory(prefix='rxc-gui-stub-') as t:
 d=Path(t); b=d/'randomx-cifra'
 b.write_text('#!/usr/bin/env python3\nfrom pathlib import Path\nimport sys\nassert sys.argv[1:3]==["info","--in"]\nassert Path(sys.argv[3]).name==" ; arquivo literal & espaços.rxc"\nprint("STUB_OK")\n')
 b.chmod(0o700)
 dec=d/' ; arquivo literal & espaços.rxc'; dec.touch()
 key=d/'key'; key.touch()
 iv=d/'iv'; iv.touch()
 cover=d/'cover'; cover.touch()
 out=d/'out'
 target=d/'target'; target.touch()
 args=m['make_command'](b,'seal',{'in':str(dec),'key':str(key),'iv-user':str(iv),'iv-state':str(d/'journal'),
     'out':str(out),'target-out':str(d/'target-novo'),'cover-wav':str(cover)})
 assert args[args.index('--cover-wav')+1]==str(cover)
 assert args[args.index('--in')+1]==str(dec)
 args=m['make_command'](b,'unlock',{'in':str(dec),'key':str(key),'target':str(target),'out':str(out)})
 assert args[1]=='unlock' and args[-1]==str(out)
 for task,data in [
  ('unlock',{'in':str(dec),'key':str(key),'target':str(target),'out':str(dec)}),
  ('iv-derive',{'central-iv':str(iv),'day':'2026-02-30','group':'1','user':'2','out':str(out)}),
  ('seal',{'in':str(dec),'key':str(key),'iv-user':str(iv),'iv-state':str(d/'journal'),'out':str(out),'target-out':str(out)})
 ]:
  try: m['make_command'](b,task,data)
  except ValueError: continue
  raise AssertionError(task)
 messages=queue.Queue(); lock=threading.Lock(); state={}
 argv=m['make_command'](b,'info',{'in':str(dec)})
 m['run_child'](b,argv,messages,lock,state)
 assert messages.get_nowait()==('line','STUB_OK\n')
 assert messages.get_nowait()==('done',0) and state['child'] is None
print('PASS GUI: argumentos, WAV, decifrar, validações de saída/data, subprocesso sem shell')
