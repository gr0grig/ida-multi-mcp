"""Persistent namespaces remain explicit, IDB-scoped and compatible with py_eval."""
import sys
import pytest
from test_py_eval_semantics import _loaded_api_python


@pytest.fixture
def api():
    with _loaded_api_python() as module:
        state={'path':'HD_Launcher.i64','digest':b'a'*32}
        sys.modules['idc'].get_idb_path=lambda:state['path']
        sys.modules['ida_nalt'].retrieve_input_file_sha256=lambda:state['digest']
        module._test_database=state
        yield module


def create(api,name='recovery'):
    result=api.py_context('create',name=name)
    assert 'error' not in result
    return result['context_id']


def test_default_mode_is_stateless_and_contexts_are_isolated(api):
    token=create(api)
    other=create(api)
    api.py_eval('answer=42',context_id=token)
    assert api.py_eval('answer',context_id=token)['result']=='42'
    assert 'NameError' in api.py_eval('answer')['stderr']
    assert 'NameError' in api.py_eval('answer',context_id=other)['stderr']
    api.py_eval('only_fresh=1')
    assert 'NameError' in api.py_eval('only_fresh',context_id=token)['stderr']


def test_functions_see_later_global_updates_and_objects_keep_identity(api):
    token=create(api,'Разбор HD 🎮')
    assert api.py_eval('base=40\nitems=[]\ndef add(value):\n    return base+value',context_id=token)['stderr']==''
    result=api.py_eval('base=41\nitems.append(add(1))\nitems',context_id=token)
    assert result['result']=='[42]'
    metadata=api.py_context('inspect',context_id=token)
    assert metadata['name']=='Разбор HD 🎮'
    assert {v['name'] for v in metadata['variables']}=={'base','items','add'}
    assert metadata['executions']==2 and metadata['last_status']=='ok'


def test_reset_and_delete_do_not_affect_other_contexts(api):
    a=create(api);b=create(api)
    api.py_eval('x=1',context_id=a);api.py_eval('x=2',context_id=b)
    reset=api.py_context('reset',context_id=a)
    assert reset['variables']==[] and reset['executions']==0
    assert 'NameError' in api.py_eval('x',context_id=a)['stderr']
    assert api.py_eval('x',context_id=b)['result']=='2'
    assert api.py_context('delete',context_id=a)['deleted'] is True
    assert 'Unknown Python context' in api.py_eval('x',context_id=a)['stderr']
    assert api.py_context('list')['count']==1


def test_error_keeps_partial_bindings_and_does_not_replay_stale_result(api):
    token=create(api)
    api.py_eval('result=7',context_id=token)
    assert api.py_eval('x=0',context_id=token)['result']=='0'
    assert api.py_eval('x=1',context_id=token)['result']==''
    failed=api.py_eval('kept=99\nraise ValueError("bad")',context_id=token)
    assert 'ValueError' in failed['stderr']
    assert api.py_context('inspect',context_id=token)['last_status']=='error'
    assert api.py_eval('kept',context_id=token)['result']=='99'


@pytest.mark.parametrize('change',['path','digest','close'])
def test_database_changes_invalidate_context_ids(api,change):
    token=create(api)
    api.py_eval('answer=42',context_id=token)
    if change=='path':api._test_database['path']='Other.i64'
    elif change=='digest':api._test_database['digest']=b'b'*32
    else:api.clear_python_contexts()
    assert 'Unknown Python context' in api.py_eval('answer',context_id=token)['stderr']
    assert api.py_context('list')['count']==0


def test_context_limit_is_explicit_and_deletion_releases_capacity(api):
    ids=[create(api) for _ in range(32)]
    assert 'limit' in api.py_context('create')['error']
    api.py_context('delete',context_id=ids[0])
    assert create(api) not in ids


def test_inspection_does_not_execute_repr(api):
    token=create(api)
    api.py_eval('x=1',context_id=token)
    class DangerousRepr:
        def __repr__(self):raise AssertionError('repr must not run')
    api._PY_CONTEXTS[token]['namespace']['danger']=DangerousRepr()
    assert {'name':'danger','type':'DangerousRepr'} in api.py_context('inspect',context_id=token)['variables']


def test_execution_restrictions_and_prebound_helpers_are_preserved(api):
    token=create(api)
    assert 'not allowed' in api.py_eval('import os',context_id=token)['stderr']
    api.py_eval('parse_address="shadowed"',context_id=token)
    assert api.py_eval('parse_address("0x20")',context_id=token)['result']=='32'
    assert 'NameError' in api.py_eval('open("data.txt")',context_id=token)['stderr']


def test_cancellation_is_propagated_and_marks_the_context(api,monkeypatch):
    token=create(api)
    def cancelled(*args,**kwargs):raise api.CancelledError('cancelled')
    monkeypatch.setattr(api,'_execute_py_eval_code',cancelled)
    with pytest.raises(api.CancelledError):api.py_eval('x=1',context_id=token)
    assert api.py_context('inspect',context_id=token)['last_status']=='cancelled'


def test_saved_result_is_bounded_and_keeps_native_value(api):
    ctx = create(api)
    result = api.py_eval("['я' * 2000, [1, 2], 7] * 1000", ctx, save_as="rows")
    assert result["result"] == ""
    assert result["summary"] == {"name": "rows", "type": "list", "count": 3000,
                                 "preview": ["я" * 79 + "…", {"type": "list"}, 7]}
    assert api.py_eval("len(rows[0])", ctx)["result"] == "2000"
    assert api.py_eval("rows[2]", ctx, save_as="rows")["summary"]["preview"] == 7
    assert api.py_eval("1", save_as="rows")["stderr"]
    assert api.py_eval("rows = 0", ctx, save_as="idaapi")["stderr"]
    assert api.py_eval("rows", ctx)["result"] == "7"
