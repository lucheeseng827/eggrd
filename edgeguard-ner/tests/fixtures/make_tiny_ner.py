"""Builds the stand-in token classifiers for the windowing tests: tiny-ner.onnx, whose sequence
length is dynamic, and tiny-ner-fixed16.onnx, the same graph taking exactly [1, 16] inputs (a model
exported with a fixed shape).

Labels ["O", "B-PER", "I-PER"]. Token id 5 ("alice") scores B-PER, id 6 ("smith") scores I-PER,
everything else O. Inputs input_ids and attention_mask, int64; output logits [batch, seq, 3]. Regenerate with:
  podman run --rm -v "$PWD:/w" -w /w python:3.12-slim sh -c "pip -q install onnx==1.17.0 && python make_tiny_ner.py"
"""
import onnx
from onnx import TensorProto, helper


def const(name, value, dtype=TensorProto.INT64):
    return helper.make_node("Constant", [], [name], value=helper.make_tensor(name + "_t", dtype, [], [value]))

nodes = [
    const("five", 5),
    const("six", 6),
    const("ten", 10.0, TensorProto.FLOAT),
    helper.make_node("Constant", [], ["axes"], value=helper.make_tensor("axes_t", TensorProto.INT64, [1], [2])),
    helper.make_node("Equal", ["input_ids", "five"], ["is_b"]),
    helper.make_node("Equal", ["input_ids", "six"], ["is_i"]),
    helper.make_node("Cast", ["is_b"], ["b"], to=TensorProto.FLOAT),
    helper.make_node("Cast", ["is_i"], ["i"], to=TensorProto.FLOAT),
    helper.make_node("Add", ["b", "i"], ["bi"]),
    helper.make_node("Mul", ["b", "ten"], ["b10"]),
    helper.make_node("Mul", ["i", "ten"], ["i10"]),
    helper.make_node("Mul", ["bi", "ten"], ["bi10"]),
    helper.make_node("Sub", ["ten", "bi10"], ["o10"]),
    helper.make_node("Unsqueeze", ["o10", "axes"], ["o3"]),
    helper.make_node("Unsqueeze", ["b10", "axes"], ["b3"]),
    helper.make_node("Unsqueeze", ["i10", "axes"], ["i3"]),
    helper.make_node("Concat", ["o3", "b3", "i3"], ["logits"], axis=2),
]

def save(path, batch, seq):
    ids = helper.make_tensor_value_info("input_ids", TensorProto.INT64, [batch, seq])
    mask = helper.make_tensor_value_info("attention_mask", TensorProto.INT64, [batch, seq])
    out = helper.make_tensor_value_info("logits", TensorProto.FLOAT, [batch, seq, 3])
    graph = helper.make_graph(nodes, "tiny_ner", [ids, mask], [out])
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)])
    model.ir_version = 8
    onnx.checker.check_model(model)
    onnx.save(model, path)


save("tiny-ner.onnx", "batch", "seq")
save("tiny-ner-fixed16.onnx", 1, 16)
