# app.py - Production Ready for Render
from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
import requests
import json
from datetime import datetime
import logging
import os
from typing import Optional, Dict, Any

# Logging setup
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)  # Enable CORS for all routes

# Firebase Configuration - Environment variable se lo
FIREBASE_URL = os.environ.get('FIREBASE_URL', "https://tg-db-5fa29-default-rtdb.firebaseio.com")

class FirebaseDB:
    def __init__(self):
        self.base_url = FIREBASE_URL
        self.users_path = "users"
    
    def _make_request(self, method: str, path: str, data: Optional[Dict] = None) -> Optional[Dict]:
        """Generic method to make Firebase REST API requests"""
        url = f"{self.base_url}/{path}.json"
        try:
            if method == "GET":
                response = requests.get(url, timeout=10)
            elif method == "PUT":
                response = requests.put(url, json=data, timeout=10)
            elif method == "PATCH":
                response = requests.patch(url, json=data, timeout=10)
            elif method == "DELETE":
                response = requests.delete(url, timeout=10)
            else:
                return None
            
            if response.status_code in [200, 201, 204]:
                return response.json() if response.text else {}
            else:
                logger.error(f"Firebase {method} request failed: {response.status_code} - {response.text}")
                return None
        except requests.exceptions.RequestException as e:
            logger.error(f"Firebase request error: {e}")
            return None

    # ============== USER MANAGEMENT ==============
    def create_user(self, user_id: int, first_name: str, username: str = None) -> bool:
        """Create a new user if they don't exist"""
        user_path = f"{self.users_path}/{user_id}"
        
        # Check if user already exists
        existing_user = self._make_request("GET", user_path)
        if existing_user:
            logger.info(f"User {user_id} already exists")
            return True
        
        # Create new user
        user_data = {
            "user_id": user_id,
            "name": first_name,
            "username": username or "",
            "joined_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "points": 0,
            "credits": 0,
            "total_credits_purchased": 0,
            "total_cards_generated": 0,
            "total_cards_checked": 0,
            "last_checked_card": None,
            "daily": {}
        }
        
        result = self._make_request("PUT", user_path, user_data)
        if result is not None:
            logger.info(f"User {user_id} created successfully")
            return True
        return False

    def get_user(self, user_id: int) -> Optional[Dict]:
        """Get user data from Firebase"""
        user_path = f"{self.users_path}/{user_id}"
        return self._make_request("GET", user_path)

    def get_user_by_username(self, username: str) -> Optional[Dict]:
        """Get user by username"""
        all_users = self.get_all_users()
        if not all_users:
            return None
        
        for user_id, user_data in all_users.items():
            if user_data.get("username", "").lower() == username.lower():
                return {**user_data, "user_id": int(user_id)}
        return None

    def update_user(self, user_id: int, data: Dict) -> bool:
        """Update specific fields of a user using PATCH"""
        user_path = f"{self.users_path}/{user_id}"
        result = self._make_request("PATCH", user_path, data)
        return result is not None

    def delete_user(self, user_id: int) -> bool:
        """Delete a user from Firebase"""
        user_path = f"{self.users_path}/{user_id}"
        result = self._make_request("DELETE", user_path)
        return result is not None

    def get_all_users(self) -> Optional[Dict]:
        """Get all users (Admin function)"""
        result = self._make_request("GET", self.users_path)
        return result

    # ============== CREDITS MANAGEMENT ==============
    def add_credits(self, user_id: int, amount: int) -> bool:
        """Add credits to a user"""
        user = self.get_user(user_id)
        if not user:
            logger.error(f"User {user_id} not found")
            return False
        
        current_credits = user.get("credits", 0)
        current_purchased = user.get("total_credits_purchased", 0)
        
        update_data = {
            "credits": current_credits + amount,
            "total_credits_purchased": current_purchased + amount
        }
        return self.update_user(user_id, update_data)

    def deduct_credits(self, user_id: int, amount: int) -> bool:
        """Deduct credits from a user"""
        user = self.get_user(user_id)
        if not user:
            logger.error(f"User {user_id} not found")
            return False
        
        current_credits = user.get("credits", 0)
        if current_credits < amount:
            return False
        
        return self.update_user(user_id, {"credits": current_credits - amount})

    # ============== CARDS MANAGEMENT ==============
    def increment_cards_generated(self, user_id: int) -> bool:
        """Increment total cards generated count"""
        user = self.get_user(user_id)
        if not user:
            logger.error(f"User {user_id} not found")
            return False
        
        current_cards = user.get("total_cards_generated", 0)
        return self.update_user(user_id, {"total_cards_generated": current_cards + 1})

    def increment_cards_checked(self, user_id: int, card_id: str = None) -> bool:
        """Increment total cards checked count"""
        user = self.get_user(user_id)
        if not user:
            logger.error(f"User {user_id} not found")
            return False
        
        current_checked = user.get("total_cards_checked", 0)
        update_data = {
            "total_cards_checked": current_checked + 1
        }
        
        if card_id:
            update_data["last_checked_card"] = card_id
        
        return self.update_user(user_id, update_data)

    # ============== DAILY STATISTICS ==============
    def update_daily_stats(self, user_id: int, messages: int = 0, actions: int = 0, 
                          commands: int = 0, cards_generated: int = 0, 
                          cards_checked: int = 0) -> bool:
        """Update daily statistics for a user"""
        today = datetime.now().strftime("%Y-%m-%d")
        user_path = f"{self.users_path}/{user_id}/daily/{today}"
        
        # Get existing daily stats
        existing_stats = self._make_request("GET", user_path)
        
        if existing_stats:
            # Increment existing stats
            daily_data = {
                "messages": existing_stats.get("messages", 0) + messages,
                "actions": existing_stats.get("actions", 0) + actions,
                "commands": existing_stats.get("commands", 0) + commands,
                "cards_generated": existing_stats.get("cards_generated", 0) + cards_generated,
                "cards_checked": existing_stats.get("cards_checked", 0) + cards_checked
            }
        else:
            # Create new daily stats
            daily_data = {
                "messages": messages,
                "actions": actions,
                "commands": commands,
                "cards_generated": cards_generated,
                "cards_checked": cards_checked
            }
        
        result = self._make_request("PATCH", user_path, daily_data)
        return result is not None

    # ============== LEADERBOARD ==============
    def get_leaderboard(self, limit: int = 10, sort_by: str = "credits") -> Optional[Dict]:
        """Get leaderboard by credits or cards generated"""
        users = self.get_all_users()
        if not users:
            return None
        
        # Sort users by specified field
        sorted_users = sorted(
            users.items(),
            key=lambda x: x[1].get(sort_by, 0),
            reverse=True
        )[:limit]
        
        return dict(sorted_users)


# Initialize Firebase DB
db = FirebaseDB()

# ==================== API ENDPOINTS ====================

@app.route('/', methods=['GET'])
def home():
    """Home endpoint with API documentation"""
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Telegram Bot API</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
            .container { max-width: 800px; margin: 0 auto; background: white; padding: 20px; border-radius: 10px; }
            h1 { color: #333; }
            .endpoint { background: #e8f4f8; padding: 10px; margin: 10px 0; border-radius: 5px; }
            .method { color: #2e86c1; font-weight: bold; }
            .path { color: #1a5276; }
            code { background: #f0f0f0; padding: 2px 5px; border-radius: 3px; }
            .status { color: green; font-weight: bold; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🚀 Telegram Bot API</h1>
            <p><span class="status">✅ Server is Running</span></p>
            <p>Firebase Realtime Database Integration</p>
            
            <h2>📋 Available Endpoints:</h2>
            
            <div class="endpoint">
                <span class="method">GET</span> <span class="path">/admin</span>
                <p>Get all users data in JSON format</p>
            </div>
            
            <div class="endpoint">
                <span class="method">POST</span> <span class="path">/user/create</span>
                <p>Create a new user</p>
                <code>{"user_id": 123, "first_name": "John", "username": "john"}</code>
            </div>
            
            <div class="endpoint">
                <span class="method">GET</span> <span class="path">/user/&lt;user_id&gt;</span>
                <p>Get user data by ID</p>
            </div>
            
            <div class="endpoint">
                <span class="method">GET</span> <span class="path">/user/username/&lt;username&gt;</span>
                <p>Get user data by username</p>
            </div>
            
            <div class="endpoint">
                <span class="method">PATCH</span> <span class="path">/user/&lt;user_id&gt;</span>
                <p>Update user data</p>
                <code>{"credits": 10, "points": 5}</code>
            </div>
            
            <div class="endpoint">
                <span class="method">DELETE</span> <span class="path">/user/&lt;user_id&gt;</span>
                <p>Delete a user</p>
            </div>
            
            <div class="endpoint">
                <span class="method">POST</span> <span class="path">/user/&lt;user_id&gt;/credits</span>
                <p>Add credits to user</p>
                <code>{"amount": 10}</code>
            </div>
            
            <div class="endpoint">
                <span class="method">POST</span> <span class="path">/user/&lt;user_id&gt;/card/generate</span>
                <p>Generate a card (deducts 1 credit)</p>
            </div>
            
            <div class="endpoint">
                <span class="method">POST</span> <span class="path">/user/&lt;user_id&gt;/card/check</span>
                <p>Check a card (increments cards_checked)</p>
                <code>{"card_id": "card_123"}</code>
            </div>
            
            <div class="endpoint">
                <span class="method">POST</span> <span class="path">/user/&lt;user_id&gt;/daily</span>
                <p>Update daily statistics</p>
                <code>{"messages": 5, "actions": 3, "commands": 2}</code>
            </div>
            
            <div class="endpoint">
                <span class="method">GET</span> <span class="path">/leaderboard</span>
                <p>Get leaderboard (top 10 by credits)</p>
            </div>
            
            <div class="endpoint">
                <span class="method">GET</span> <span class="path">/stats</span>
                <p>Get overall statistics</p>
            </div>
            
            <h2>🔐 Admin Endpoints:</h2>
            <div class="endpoint">
                <span class="method">GET</span> <span class="path">/admin/users</span>
                <p>Get all users data</p>
            </div>
            <div class="endpoint">
                <span class="method">POST</span> <span class="path">/admin/credit</span>
                <p>Add credits by username</p>
                <code>{"username": "john", "amount": 10}</code>
            </div>
        </div>
    </body>
    </html>
    """
    return render_template_string(html)

# ==================== ADMIN ENDPOINTS ====================

@app.route('/admin', methods=['GET'])
@app.route('/admin/users', methods=['GET'])
def admin_get_all_users():
    """Get all users data (Admin endpoint)"""
    try:
        users = db.get_all_users()
        if users:
            # Add total cards checked count in response
            total_cards_checked = sum(
                user.get('total_cards_checked', 0) 
                for user in users.values()
            )
            
            response_data = {
                "status": "success",
                "total_users": len(users),
                "total_cards_checked": total_cards_checked,
                "data": users
            }
            return jsonify(response_data), 200
        else:
            return jsonify({
                "status": "error",
                "message": "No users found or database error"
            }), 404
    except Exception as e:
        logger.error(f"Admin get all users error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

@app.route('/admin/credit', methods=['POST'])
def admin_add_credits_by_username():
    """Add credits to user by username (Admin endpoint)"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({
                "status": "error",
                "message": "Request body is required"
            }), 400
        
        username = data.get('username')
        amount = data.get('amount')
        
        if not username or not amount:
            return jsonify({
                "status": "error",
                "message": "username and amount are required"
            }), 400
        
        # Find user by username
        user = db.get_user_by_username(username)
        if not user:
            return jsonify({
                "status": "error",
                "message": f"User with username '{username}' not found"
            }), 404
        
        user_id = user['user_id']
        success = db.add_credits(user_id, amount)
        
        if success:
            updated_user = db.get_user(user_id)
            return jsonify({
                "status": "success",
                "message": f"Added {amount} credits to @{username}",
                "data": updated_user
            }), 200
        else:
            return jsonify({
                "status": "error",
                "message": "Failed to add credits"
            }), 500
            
    except Exception as e:
        logger.error(f"Admin add credits error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# ==================== USER ENDPOINTS ====================

@app.route('/user/create', methods=['POST'])
def create_user():
    """Create a new user"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({
                "status": "error",
                "message": "Request body is required"
            }), 400
        
        user_id = data.get('user_id')
        first_name = data.get('first_name')
        username = data.get('username')
        
        if not user_id or not first_name:
            return jsonify({
                "status": "error",
                "message": "user_id and first_name are required"
            }), 400
        
        success = db.create_user(user_id, first_name, username)
        
        if success:
            user_data = db.get_user(user_id)
            return jsonify({
                "status": "success",
                "message": "User created successfully",
                "data": user_data
            }), 201
        else:
            return jsonify({
                "status": "error",
                "message": "Failed to create user"
            }), 500
            
    except Exception as e:
        logger.error(f"Create user error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

@app.route('/user/<int:user_id>', methods=['GET'])
def get_user(user_id):
    """Get user data by ID"""
    try:
        user_data = db.get_user(user_id)
        if user_data:
            return jsonify({
                "status": "success",
                "data": user_data
            }), 200
        else:
            return jsonify({
                "status": "error",
                "message": f"User with ID {user_id} not found"
            }), 404
    except Exception as e:
        logger.error(f"Get user error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

@app.route('/user/username/<string:username>', methods=['GET'])
def get_user_by_username(username):
    """Get user data by username"""
    try:
        user_data = db.get_user_by_username(username)
        if user_data:
            return jsonify({
                "status": "success",
                "data": user_data
            }), 200
        else:
            return jsonify({
                "status": "error",
                "message": f"User with username '{username}' not found"
            }), 404
    except Exception as e:
        logger.error(f"Get user by username error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

@app.route('/user/<int:user_id>', methods=['PATCH'])
def update_user(user_id):
    """Update user data"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({
                "status": "error",
                "message": "Request body is required"
            }), 400
        
        # Check if user exists
        user = db.get_user(user_id)
        if not user:
            return jsonify({
                "status": "error",
                "message": f"User with ID {user_id} not found"
            }), 404
        
        success = db.update_user(user_id, data)
        
        if success:
            updated_user = db.get_user(user_id)
            return jsonify({
                "status": "success",
                "message": "User updated successfully",
                "data": updated_user
            }), 200
        else:
            return jsonify({
                "status": "error",
                "message": "Failed to update user"
            }), 500
            
    except Exception as e:
        logger.error(f"Update user error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

@app.route('/user/<int:user_id>', methods=['DELETE'])
def delete_user(user_id):
    """Delete a user"""
    try:
        # Check if user exists
        user = db.get_user(user_id)
        if not user:
            return jsonify({
                "status": "error",
                "message": f"User with ID {user_id} not found"
            }), 404
        
        success = db.delete_user(user_id)
        
        if success:
            return jsonify({
                "status": "success",
                "message": f"User {user_id} deleted successfully"
            }), 200
        else:
            return jsonify({
                "status": "error",
                "message": "Failed to delete user"
            }), 500
            
    except Exception as e:
        logger.error(f"Delete user error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# ==================== CREDITS ENDPOINTS ====================

@app.route('/user/<int:user_id>/credits', methods=['POST'])
def add_user_credits(user_id):
    """Add credits to user"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({
                "status": "error",
                "message": "Request body is required"
            }), 400
        
        amount = data.get('amount')
        if not amount or not isinstance(amount, int):
            return jsonify({
                "status": "error",
                "message": "amount (integer) is required"
            }), 400
        
        # Check if user exists
        user = db.get_user(user_id)
        if not user:
            return jsonify({
                "status": "error",
                "message": f"User with ID {user_id} not found"
            }), 404
        
        success = db.add_credits(user_id, amount)
        
        if success:
            updated_user = db.get_user(user_id)
            return jsonify({
                "status": "success",
                "message": f"Added {amount} credits to user {user_id}",
                "data": updated_user
            }), 200
        else:
            return jsonify({
                "status": "error",
                "message": "Failed to add credits"
            }), 500
            
    except Exception as e:
        logger.error(f"Add credits error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# ==================== CARDS ENDPOINTS ====================

@app.route('/user/<int:user_id>/card/generate', methods=['POST'])
def generate_card(user_id):
    """Generate a new card (deducts 1 credit)"""
    try:
        # Check if user exists
        user = db.get_user(user_id)
        if not user:
            return jsonify({
                "status": "error",
                "message": f"User with ID {user_id} not found"
            }), 404
        
        credits = user.get('credits', 0)
        if credits < 1:
            return jsonify({
                "status": "error",
                "message": "Insufficient credits! Need 1 credit to generate a card.",
                "data": user
            }), 400
        
        # Generate card (deduct credit, increment count)
        db.deduct_credits(user_id, 1)
        db.increment_cards_generated(user_id)
        db.update_daily_stats(user_id, cards_generated=1)
        
        card_id = f"card_{datetime.now().strftime('%Y%m%d%H%M%S')}_{user_id}"
        
        updated_user = db.get_user(user_id)
        return jsonify({
            "status": "success",
            "message": "Card generated successfully",
            "card_id": card_id,
            "data": updated_user
        }), 200
            
    except Exception as e:
        logger.error(f"Generate card error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

@app.route('/user/<int:user_id>/card/check', methods=['POST'])
def check_card(user_id):
    """Check a card (increments cards_checked)"""
    try:
        data = request.get_json()
        card_id = data.get('card_id') if data else None
        
        # Check if user exists
        user = db.get_user(user_id)
        if not user:
            return jsonify({
                "status": "error",
                "message": f"User with ID {user_id} not found"
            }), 404
        
        # Increment cards checked
        db.increment_cards_checked(user_id, card_id)
        db.update_daily_stats(user_id, cards_checked=1)
        
        updated_user = db.get_user(user_id)
        return jsonify({
            "status": "success",
            "message": "Card checked successfully",
            "card_id": card_id,
            "data": updated_user
        }), 200
            
    except Exception as e:
        logger.error(f"Check card error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# ==================== DAILY STATS ENDPOINTS ====================

@app.route('/user/<int:user_id>/daily', methods=['POST'])
def update_daily_stats(user_id):
    """Update daily statistics"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({
                "status": "error",
                "message": "Request body is required"
            }), 400
        
        # Check if user exists
        user = db.get_user(user_id)
        if not user:
            return jsonify({
                "status": "error",
                "message": f"User with ID {user_id} not found"
            }), 404
        
        messages = data.get('messages', 0)
        actions = data.get('actions', 0)
        commands = data.get('commands', 0)
        cards_generated = data.get('cards_generated', 0)
        cards_checked = data.get('cards_checked', 0)
        
        success = db.update_daily_stats(
            user_id, 
            messages=messages,
            actions=actions,
            commands=commands,
            cards_generated=cards_generated,
            cards_checked=cards_checked
        )
        
        if success:
            updated_user = db.get_user(user_id)
            return jsonify({
                "status": "success",
                "message": "Daily stats updated successfully",
                "data": updated_user
            }), 200
        else:
            return jsonify({
                "status": "error",
                "message": "Failed to update daily stats"
            }), 500
            
    except Exception as e:
        logger.error(f"Update daily stats error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# ==================== LEADERBOARD ENDPOINTS ====================

@app.route('/leaderboard', methods=['GET'])
def get_leaderboard():
    """Get leaderboard"""
    try:
        sort_by = request.args.get('sort_by', 'credits')
        limit = int(request.args.get('limit', 10))
        
        leaderboard = db.get_leaderboard(limit, sort_by)
        
        if leaderboard:
            # Format response
            formatted_data = []
            for user_id, user_data in leaderboard.items():
                formatted_data.append({
                    "user_id": int(user_id),
                    "name": user_data.get('name', 'N/A'),
                    "username": user_data.get('username', 'N/A'),
                    "credits": user_data.get('credits', 0),
                    "cards_generated": user_data.get('total_cards_generated', 0),
                    "cards_checked": user_data.get('total_cards_checked', 0)
                })
            
            return jsonify({
                "status": "success",
                "sort_by": sort_by,
                "limit": limit,
                "data": formatted_data
            }), 200
        else:
            return jsonify({
                "status": "error",
                "message": "No users found"
            }), 404
            
    except Exception as e:
        logger.error(f"Get leaderboard error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# ==================== STATISTICS ENDPOINT ====================

@app.route('/stats', methods=['GET'])
def get_stats():
    """Get overall statistics"""
    try:
        users = db.get_all_users()
        if not users:
            return jsonify({
                "status": "error",
                "message": "No users found"
            }), 404
        
        total_users = len(users)
        total_credits = sum(user.get('credits', 0) for user in users.values())
        total_cards_generated = sum(user.get('total_cards_generated', 0) for user in users.values())
        total_cards_checked = sum(user.get('total_cards_checked', 0) for user in users.values())
        total_points = sum(user.get('points', 0) for user in users.values())
        
        return jsonify({
            "status": "success",
            "stats": {
                "total_users": total_users,
                "total_credits": total_credits,
                "total_cards_generated": total_cards_generated,
                "total_cards_checked": total_cards_checked,
                "total_points": total_points,
                "average_credits": round(total_credits / total_users, 2) if total_users > 0 else 0
            }
        }), 200
            
    except Exception as e:
        logger.error(f"Get stats error: {e}")
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# ==================== ERROR HANDLING ====================

@app.errorhandler(404)
def not_found(error):
    return jsonify({
        "status": "error",
        "message": "Endpoint not found"
    }), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({
        "status": "error",
        "message": "Internal server error"
    }), 500

# Health check endpoint for Render
@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint for Render"""
    return jsonify({
        "status": "healthy",
        "timestamp": datetime.now().isoformat()
    }), 200

if __name__ == '__main__':
    # Render provides PORT environment variable
    port = int(os.environ.get('PORT', 5000))
    print("🚀 Starting Flask API Server...")
    print("📍 Firebase URL:", FIREBASE_URL)
    print("📋 API Documentation: http://localhost:" + str(port) + "/")
    print("👑 Admin Endpoint: http://localhost:" + str(port) + "/admin")
    print("🔧 Production mode: ON")
    app.run(host='0.0.0.0', port=port, debug=False)
