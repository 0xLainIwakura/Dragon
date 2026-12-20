package store

import (
	"context"
	"fmt"
	"log"
	"time"

	"dragon/teamserver/internal/models"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// Store wraps the MongoDB client for session queries.
type Store struct {
	client     *mongo.Client
	database   string
	collection string
	connected  bool
}

// NewStore creates a MongoDB store. It tries to connect but does not
// fail if MongoDB is unreachable. The bridge can work without it.
func NewStore(uri, database, collection string) *Store {
	s := &Store{
		database:   database,
		collection: collection,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		log.Printf("[store] warning: cannot connect to MongoDB: %v", err)
		return s
	}

	// Ping to verify connection
	if err := client.Ping(ctx, nil); err != nil {
		log.Printf("[store] warning: MongoDB ping failed: %v", err)
		return s
	}

	s.client = client
	s.connected = true
	log.Printf("[store] connected to MongoDB at %s", uri)
	return s
}

// IsConnected returns true if MongoDB is reachable.
func (s *Store) IsConnected() bool {
	return s.connected
}

// GetSessions returns all sessions from MongoDB.
func (s *Store) GetSessions() ([]models.Session, error) {
	if !s.connected {
		return nil, fmt.Errorf("MongoDB is not connected")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	coll := s.client.Database(s.database).Collection(s.collection)
	cursor, err := coll.Find(ctx, bson.M{})
	if err != nil {
		return nil, fmt.Errorf("cannot query sessions: %w", err)
	}
	defer cursor.Close(ctx)

	var sessions []models.Session
	if err := cursor.All(ctx, &sessions); err != nil {
		return nil, fmt.Errorf("cannot decode sessions: %w", err)
	}

	return sessions, nil
}

// GetSession returns a single session by ID.
func (s *Store) GetSession(id string) (*models.Session, error) {
	if !s.connected {
		return nil, fmt.Errorf("MongoDB is not connected")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	coll := s.client.Database(s.database).Collection(s.collection)
	var session models.Session
	err := coll.FindOne(ctx, bson.M{"_id": id}).Decode(&session)
	if err != nil {
		return nil, fmt.Errorf("session not found: %w", err)
	}

	return &session, nil
}

// Close disconnects from MongoDB.
func (s *Store) Close() {
	if s.client != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		s.client.Disconnect(ctx)
	}
}