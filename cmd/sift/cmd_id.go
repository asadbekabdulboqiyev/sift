package main

import (
	"fmt"

	"github.com/asadbekabdulboqiyev/sift/internal/authz"
)

func cmdID() {
	fmt.Println(authz.MachineID())
}
