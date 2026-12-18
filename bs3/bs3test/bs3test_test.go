package bs3test

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// TestDeleteObjects verifies that DeleteObjects removes the named keys and
// leaves everything else alone.
func TestDeleteObjects(t *testing.T) {
	f := New()
	f.Objects["keep/a"] = StoredObject{Data: []byte("a")}
	f.Objects["del/b"] = StoredObject{Data: []byte("b")}
	f.Objects["del/c"] = StoredObject{Data: []byte("c")}

	_, err := f.DeleteObjects(context.Background(), &s3.DeleteObjectsInput{
		Delete: &types.Delete{
			Objects: []types.ObjectIdentifier{
				{Key: aws.String("del/b")},
				{Key: aws.String("del/c")},
			},
		},
	})
	if err != nil {
		t.Fatalf("DeleteObjects: %s", err)
	}

	if _, ok := f.Objects["keep/a"]; !ok {
		t.Error("keep/a was deleted")
	}
	if _, ok := f.Objects["del/b"]; ok {
		t.Error("del/b was not deleted")
	}
	if _, ok := f.Objects["del/c"]; ok {
		t.Error("del/c was not deleted")
	}
}

// TestDeleteObjectsMalformed verifies that DeleteObjects returns an error,
// rather than panicking or deleting anything, on a nil Delete or nil Key.
func TestDeleteObjectsMalformed(t *testing.T) {
	f := New()
	f.Objects["a"] = StoredObject{Data: []byte("a")}
	ctx := context.Background()

	_, err := f.DeleteObjects(ctx, &s3.DeleteObjectsInput{})
	if err == nil {
		t.Error("DeleteObjects with nil Delete: got nil error")
	}

	_, err = f.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: aws.String("a")}, {}}},
	})
	if err == nil {
		t.Error("DeleteObjects with nil Key: got nil error")
	}
	if _, ok := f.Objects["a"]; !ok {
		t.Error("a was deleted by a rejected request")
	}
}
