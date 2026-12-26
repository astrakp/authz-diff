from authz_diff.spec import load_endpoints


def test_load_simple_endpoints(tmp_path):
    p = tmp_path / "e.json"
    p.write_text('{"endpoints":[{"method":"get","path":"/x","name":"x","public":true}]}')
    eps = load_endpoints(str(p))
    assert len(eps) == 1
    assert eps[0].method == "GET"
    assert eps[0].path == "/x"
    assert eps[0].public is True


def test_load_openapi(tmp_path):
    p = tmp_path / "o.json"
    p.write_text('''{
      "openapi":"3.0.0",
      "paths":{
        "/users/{id}":{
          "get":{
            "operationId":"getUser",
            "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"},"example":7}]
          }
        }
      }
    }''')
    eps = load_endpoints(str(p))
    assert len(eps) == 1
    assert eps[0].name == "getUser"
    assert eps[0].path_params["id"] == "7"
    assert eps[0].resolved_path() == "/users/7"


def test_load_endpoints_per_role_vars(tmp_path):
    p = tmp_path / "e.json"
    p.write_text('{"endpoints":[{"method":"GET","path":"/users/{id}","path_params_by_role":{"userA":{"id":"1"},"userB":{"id":"2"}},"owner_role":"userA"}]}')
    eps = load_endpoints(str(p))
    assert eps[0].owner_role == "userA"
    assert eps[0].path_params_by_role["userB"]["id"] == "2"
