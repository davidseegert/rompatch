//go:build js && wasm

package main

import (
	"fmt"
	"syscall/js"

	"github.com/peplow/rompatch/internal/engine"
	"github.com/peplow/rompatch/pkg/patcher"
)

// WebAssembly bridge exporting patching API to JavaScript.
// JS usage:
// const result = window.applyRomPatch(patchUint8Array, sourceUint8Array, optionalFormatStr);

func applyPatchWrapper(this js.Value, args []js.Value) any {
	if len(args) < 2 {
		return map[string]any{
			"error": "expected at least 2 arguments: (patchBytes, sourceBytes, [format])",
		}
	}

	patchVal := args[0]
	sourceVal := args[1]

	forceFormat := ""
	if len(args) >= 3 && args[2].Type() == js.TypeString {
		forceFormat = args[2].String()
	}

	patchLen := patchVal.Get("byteLength").Int()
	patchBytes := make([]byte, patchLen)
	js.CopyBytesToGo(patchBytes, patchVal)

	sourceLen := sourceVal.Get("byteLength").Int()
	sourceBytes := make([]byte, sourceLen)
	js.CopyBytesToGo(sourceBytes, sourceVal)

	res, err := engine.Apply(sourceBytes, patchBytes, "", forceFormat, patcher.ApplyOptions{})
	if err != nil {
		return map[string]any{
			"error": err.Error(),
		}
	}

	outArray := js.Global().Get("Uint8Array").New(len(res.Target))
	js.CopyBytesToJS(outArray, res.Target)

	return map[string]any{
		"target": outArray,
		"format": string(res.Format),
	}
}

func main() {
	c := make(chan struct{}, 0)
	js.Global().Set("applyRomPatch", js.FuncOf(applyPatchWrapper))
	fmt.Println("rompatch WebAssembly engine initialized.")
	<-c
}
