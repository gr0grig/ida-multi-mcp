"""Raw pointer string decoding, including the launcher's CP1251 messages."""
import ast,codecs
from pathlib import Path
from types import SimpleNamespace

import pytest


def load_reader(raw):
    path=Path(__file__).parents[1]/'src/ida_multi_mcp/ida_mcp/api_memory.py'
    nodes = [node for node in ast.parse(path.read_text(encoding='utf-8')).body
             if isinstance(node, ast.FunctionDef) and node.name in ('get_string', '_read_terminated_text')]
    for node in nodes:
        node.decorator_list = []
    ns={'codecs':codecs,'normalize_list_input':lambda x:x if isinstance(x,list) else [x],
        'parse_address':lambda x:int(x,0),'read_bytes_bss_safe':lambda ea,size,**kwargs:raw[ea-0x1000:ea-0x1000+size],
        'idaapi':SimpleNamespace(getseg=lambda ea:SimpleNamespace(end_ea=0x1000+len(raw)))}
    tree=ast.fix_missing_locations(ast.Module(body=[ast.ImportFrom(module='__future__',names=[ast.alias(name='annotations')],level=0),*nodes],type_ignores=[]))
    exec(compile(tree,str(path),'exec'),ns)
    return ns['get_string']


@pytest.mark.parametrize('encoding,terminator', [('utf-8',b'\0'),('utf-16le',b'\0\0'),('utf-16be',b'\0\0'),('utf-32le',b'\0'*4)])
def test_unicode_pointer_round_trip(encoding,terminator):
    text='Привет, мир — 🎮'
    reader=load_reader(text.encode(encoding)+terminator)
    assert reader('0x1000',encoding=encoding)==[{'addr':'0x1000','value':text}]


def test_explicit_cp1251_does_not_guess_utf8():
    text='Не удалось загрузить HD_LauncherNative.dll'
    reader=load_reader(text.encode('cp1251')+b'\0')
    assert reader('0x1000',encoding='cp1251')[0]['value']==text


def test_invalid_utf8_and_unterminated_strings_return_errors():
    invalid=load_reader(b'\xff\xfe\0')('0x1000',encoding='utf-8')[0]
    assert invalid['value'] is None and invalid['error']
    no_end=load_reader(b'abcdef')('0x1000',encoding='utf-8')[0]
    assert no_end['value'] is None and 'terminator' in no_end['error']
