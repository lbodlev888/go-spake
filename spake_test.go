package spake

import (
	"bytes"
	"fmt"
	"testing"
)

func TestSpake(t *testing.T) {
	password := []byte("helloworld")
	spake1 := Spake{Role: true}
	spake2 := Spake{Role: false}

	msg1, err := spake1.Start(password)
	if err != nil { panic(err) }

	msg2, err := spake2.Start(password)
	if err != nil { panic(err) }

	shared1, err := spake1.Finish(msg2)
	if err != nil { panic(err) }

	shared2, err := spake2.Finish(msg1)
	if err != nil { panic(err) }

	if !bytes.Equal(shared1, shared2) {
		t.Errorf("Should've been equal")
	}
	fmt.Printf("Shared1 = %x\nShared2 = %x\n", shared1, shared2)
}

func TestLetter(t *testing.T) {
	password := []byte("helloworld")
	spake1 := Spake{Role: true}
	spake2 := Spake{Role: false}

	msg1, err := spake1.Start(password)
	if err != nil { panic(err) }

	msg2, err := spake2.Start(password)
	if err != nil { panic(err) }

	shared1, err := spake1.Finish(msg2)
	if err != nil { panic(err) }

	shared2, err := spake2.Finish(msg1)
	if err != nil { panic(err) }

	if !bytes.Equal(shared1, shared2) {
		t.Errorf("Should've been equal")
	}


	letter1 := spake1.GetLetter()
	if !spake2.CheckLetter(letter1) {
		t.Errorf("Should've been true")
	}
	fmt.Println("Letter working")
}
