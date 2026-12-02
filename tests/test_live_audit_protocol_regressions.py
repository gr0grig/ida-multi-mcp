"""Output-contract regressions discovered by the HD_Launcher MCP audit."""
import ast
from pathlib import Path
from typing import Any, TypedDict
from types import SimpleNamespace

import jsonschema
import pytest
import importlib.util

from ida_multi_mcp.vendor.zeromcp import McpServer


@pytest.mark.parametrize('relative', ['ida_mcp/zeromcp/mcp.py', 'vendor/zeromcp/mcp.py'])
def test_any_nested_values_are_not_restricted_to_objects(relative):
    path = Path(__file__).parents[1]/'src/ida_multi_mcp'/relative
    tree = ast.parse(path.read_text(encoding='utf-8'))
    cls = next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='McpServer')
    node = next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='_type_to_json_schema')
    ns = {}
    exec('from typing import *\nfrom types import UnionType',ns)
    exec(compile(ast.Module(body=[node],type_ignores=[]),str(path),'exec'),ns)
    converter = SimpleNamespace()
    converter._type_to_json_schema = lambda hint: ns['_type_to_json_schema'](converter,hint)
    schema = converter._type_to_json_schema(dict[str,Any])
    jsonschema.validate({'to':[{'addr':'0x40103c','type':'code'}], 'flags':17},schema)


def test_list_return_is_object_wrapped_as_advertised():
    server = McpServer('regression')
    def list_result() -> list[dict]:
        return [{'addr':'0x401051','ok':True}]
    server.tools.methods['list_result']=list_result
    schema=server._generate_tool_schema('list_result',list_result)['outputSchema']
    result=server._mcp_tools_call('list_result',{})
    assert result['structuredContent']=={'result':[{'addr':'0x401051','ok':True}]}
    jsonschema.validate(result['structuredContent'],schema)


@pytest.mark.parametrize('relative',['ida_mcp/zeromcp/jsonrpc.py','vendor/zeromcp/jsonrpc.py'])
@pytest.mark.parametrize('text',['"Привет, мир — 🎮"','[1,2]','42'])
def test_union_accepting_string_preserves_literal_input(relative,text):
    path=Path(__file__).parents[1]/'src/ida_multi_mcp'/relative
    spec=importlib.util.spec_from_file_location('audit_jsonrpc',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    registry=module.JsonRpcRegistry()
    def echo(value:list[str] | str): return value
    registry.methods['echo']=echo
    response=registry.dispatch({'jsonrpc':'2.0','id':1,'method':'echo','params':{'value':text}})
    assert response['result']==text
